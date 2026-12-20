//! NIP-59 sealing and unsealing of account-inbox messages: Welcomes (rumor
//! kinds 442 and 444) and MDK-private recovery control (rumor kind 1159).

use crate::error::to_peeler_error;
use crate::event::decode_hex_exact;
use crate::peeler::ensure_event_identity_matches;
use crate::signer::MarmotNostrSigner;
use crate::{
    GROUP_RECOVERY_PROTOCOL_TAG, GROUP_RECOVERY_PROTOCOL_VERSION, KIND_MARMOT_PQ_WELCOME_RUMOR,
    KIND_MARMOT_WELCOME_RUMOR, KIND_MDK_GROUP_RECOVERY_RUMOR, KIND_NIP59_GIFT_WRAP,
    MAX_GROUP_RECOVERY_EVENT_BYTES, NostrTransportEvent, RECIPIENT_TAG,
};
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use cgka_traits::WallClock;
use cgka_traits::engine::{OutboundWelcome, WelcomeMetadata};
use cgka_traits::error::PeelerError;
use cgka_traits::group_recovery::{AuthenticatedGroupRecovery, GroupRecoveryMessage};
use cgka_traits::ingest::{PeeledContent, PeeledMessage, PqWelcomeProvenance};
use cgka_traits::peeler::{InboxSealer, WelcomeReceivePolicy, WelcomeWrapKeySource};
use cgka_traits::ratchet_tree_reference::{
    RATCHET_TREE_MAX_LOCATORS, RATCHET_TREE_MIN_BLOB_SIZE, RATCHET_TREE_REFERENCE_VERSION,
    RatchetTreeLocator, RatchetTreeReference,
};
use cgka_traits::transport::{EncryptedPayload, TransportEnvelope, TransportMessage};
use cgka_traits::types::{MemberId, MessageId};
use nostr::nips::nip59::UnwrappedGift;
use nostr::prelude::{
    Event, EventBuilder, FinalizeUnsignedEvent, Kind, PublicKey, RelayUrl, Tag,
    Timestamp as NostrTimestamp, UnsignedEvent,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::Arc;

const KEY_PACKAGE_EVENT_TAG: &str = "e";

const PQ_WELCOME_REWRAP_MAGIC: &[u8; 7] = b"MDKPQRW";
const PQ_WELCOME_REWRAP_VERSION: u16 = 1;
const MAX_PQ_REWRAP_FIELD_LEN: usize = 1 << 30;
const MAX_PQ_REWRAP_LOCATORS: usize = 1 << 16;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PqWelcomeRewrapMaterial {
    pq_welcome_rewrap_v1: u8,
    target: cgka_traits::peeler::PqWelcomeWrapTarget,
    mls_welcome: Vec<u8>,
    ratchet_tree_reference: Option<RatchetTreeReference>,
}

impl PqWelcomeRewrapMaterial {
    fn encode_binary(&self) -> Result<Vec<u8>, PeelerError> {
        let mut out = Vec::with_capacity(
            PQ_WELCOME_REWRAP_MAGIC.len()
                + 2
                + self.target.wrap_pk.len()
                + self.target.key_package_ref.len()
                + self.mls_welcome.len()
                + 64,
        );
        out.extend_from_slice(PQ_WELCOME_REWRAP_MAGIC);
        out.extend_from_slice(&PQ_WELCOME_REWRAP_VERSION.to_be_bytes());
        out.extend_from_slice(&self.target.kem_id.to_be_bytes());
        encode_rewrap_var_bytes(&self.target.wrap_pk, &mut out, "wrap_pk")?;
        encode_rewrap_var_bytes(&self.target.key_package_ref, &mut out, "key_package_ref")?;
        out.push(self.target.delivery_kind);
        encode_rewrap_var_bytes(&self.mls_welcome, &mut out, "mls_welcome")?;
        match &self.ratchet_tree_reference {
            None => out.push(0),
            Some(reference) => {
                if reference.locators.len() > MAX_PQ_REWRAP_LOCATORS {
                    return Err(PeelerError::WrapFailed(
                        "PQ welcome rewrap ratchet_tree locators exceed limit".into(),
                    ));
                }
                out.push(1);
                out.push(reference.version);
                out.extend_from_slice(&reference.blob_sha256);
                out.extend_from_slice(&reference.blob_size.to_be_bytes());
                out.extend_from_slice(&reference.available_until.to_be_bytes());
                let mut locators_body = Vec::new();
                for locator in &reference.locators {
                    encode_rewrap_var_bytes(
                        locator.kind.as_bytes(),
                        &mut locators_body,
                        "locator kind",
                    )?;
                    encode_rewrap_var_bytes(
                        locator.value.as_bytes(),
                        &mut locators_body,
                        "locator value",
                    )?;
                }
                encode_rewrap_var_bytes(&locators_body, &mut out, "locators")?;
            }
        }
        Ok(out)
    }

    fn decode_binary(bytes: &[u8]) -> Result<Self, PeelerError> {
        let mut rem = bytes
            .strip_prefix(PQ_WELCOME_REWRAP_MAGIC)
            .ok_or_else(|| PeelerError::WrapFailed("invalid PQ welcome rewrap magic".into()))?;
        let version = take_u16(&mut rem, "PQ welcome rewrap version")?;
        if version != PQ_WELCOME_REWRAP_VERSION {
            return Err(PeelerError::WrapFailed(format!(
                "unsupported PQ welcome rewrap version {version}"
            )));
        }
        let kem_id = take_u16(&mut rem, "kem_id")?;
        let wrap_pk = take_var_bytes(&mut rem, "wrap_pk")?.to_vec();
        let key_package_ref = take_var_bytes(&mut rem, "key_package_ref")?.to_vec();
        let delivery_kind = take_u8(&mut rem, "delivery_kind")?;
        let mls_welcome = take_var_bytes(&mut rem, "mls_welcome")?.to_vec();
        let ratchet_tree_reference = match take_u8(&mut rem, "ratchet_tree_reference tag")? {
            0 => None,
            1 => {
                let version = take_u8(&mut rem, "ratchet_tree version")?;
                let blob_sha256: [u8; 32] = take_slice(&mut rem, 32, "blob_sha256")?
                    .try_into()
                    .expect("slice len is 32");
                let blob_size = take_u32(&mut rem, "blob_size")?;
                let available_until = take_u64(&mut rem, "available_until")?;
                let mut locators_rem = take_var_bytes(&mut rem, "locators")?;
                let mut locators = Vec::new();
                while !locators_rem.is_empty() {
                    if locators.len() == MAX_PQ_REWRAP_LOCATORS {
                        return Err(PeelerError::WrapFailed(
                            "PQ welcome rewrap locators exceed limit".into(),
                        ));
                    }
                    let kind =
                        std::str::from_utf8(take_var_bytes(&mut locators_rem, "locator kind")?)
                            .map_err(|e| {
                                PeelerError::WrapFailed(format!("invalid locator kind UTF-8: {e}"))
                            })?
                            .to_owned();
                    let value =
                        std::str::from_utf8(take_var_bytes(&mut locators_rem, "locator value")?)
                            .map_err(|e| {
                                PeelerError::WrapFailed(format!("invalid locator value UTF-8: {e}"))
                            })?
                            .to_owned();
                    locators.push(RatchetTreeLocator { kind, value });
                }
                Some(RatchetTreeReference {
                    version,
                    blob_sha256,
                    blob_size,
                    available_until,
                    locators,
                })
            }
            tag => {
                return Err(PeelerError::WrapFailed(format!(
                    "invalid PQ welcome rewrap option tag {tag}"
                )));
            }
        };
        if !rem.is_empty() {
            return Err(PeelerError::WrapFailed(
                "trailing bytes in PQ welcome rewrap material".into(),
            ));
        }
        Ok(Self {
            pq_welcome_rewrap_v1: 1,
            target: cgka_traits::peeler::PqWelcomeWrapTarget {
                kem_id,
                wrap_pk,
                key_package_ref,
                delivery_kind,
            },
            mls_welcome,
            ratchet_tree_reference,
        })
    }
}

fn encode_rewrap_var_bytes(
    bytes: &[u8],
    out: &mut Vec<u8>,
    label: &str,
) -> Result<(), PeelerError> {
    if bytes.len() > MAX_PQ_REWRAP_FIELD_LEN {
        return Err(PeelerError::WrapFailed(format!(
            "PQ welcome rewrap {label} exceeds format limit"
        )));
    }
    cgka_traits::app_components::encode_quic_varint(bytes.len() as u64, out)
        .map_err(|e| PeelerError::WrapFailed(format!("PQ welcome rewrap {label}: {e}")))?;
    out.extend_from_slice(bytes);
    Ok(())
}

fn take_slice<'a>(rem: &mut &'a [u8], len: usize, label: &str) -> Result<&'a [u8], PeelerError> {
    if rem.len() < len {
        return Err(PeelerError::WrapFailed(format!(
            "truncated PQ welcome rewrap {label}"
        )));
    }
    let (head, tail) = rem.split_at(len);
    *rem = tail;
    Ok(head)
}

fn take_u8(rem: &mut &[u8], label: &str) -> Result<u8, PeelerError> {
    Ok(take_slice(rem, 1, label)?[0])
}

fn take_u16(rem: &mut &[u8], label: &str) -> Result<u16, PeelerError> {
    let b = take_slice(rem, 2, label)?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

fn take_u32(rem: &mut &[u8], label: &str) -> Result<u32, PeelerError> {
    let b = take_slice(rem, 4, label)?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn take_u64(rem: &mut &[u8], label: &str) -> Result<u64, PeelerError> {
    let b = take_slice(rem, 8, label)?;
    Ok(u64::from_be_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn take_var_bytes<'a>(rem: &mut &'a [u8], label: &str) -> Result<&'a [u8], PeelerError> {
    let (len, prefix_len) = cgka_traits::app_components::decode_quic_varint(rem)
        .map_err(|e| PeelerError::WrapFailed(format!("PQ welcome rewrap {label} length: {e}")))?;
    let len = usize::try_from(len)
        .map_err(|_| PeelerError::WrapFailed(format!("PQ welcome rewrap {label} too large")))?;
    if len > MAX_PQ_REWRAP_FIELD_LEN {
        return Err(PeelerError::WrapFailed(format!(
            "PQ welcome rewrap {label} exceeds format limit"
        )));
    }
    take_slice(rem, prefix_len, label)?;
    take_slice(rem, len, label)
}
const KEY_PACKAGE_REF_TAG: &str = "i";
const MAX_KEY_PACKAGE_REF_LEN: usize = 64;
const WELCOME_RELAYS_TAG: &str = "relays";
const RATCHET_TREE_TAG: &str = "ratchet_tree";
/// Bound on the welcome rumor `relays` tag value count (#392). Parity with
/// `MAX_RELAY_ENDPOINTS_PER_ROUTE` in `marmot-app`'s relay safety policy.
const MAX_WELCOME_RELAYS: usize = 16;
/// Bound on each welcome rumor relay URL length in bytes (#392).
const MAX_WELCOME_RELAY_URL_LEN: usize = 512;

/// JSON bytes of a signed kind-13 seal with empty tags and empty content,
/// for a 10-digit `created_at`.
const SEAL_JSON_OVERHEAD: usize = 343;
/// JSON bytes of a signed kind-1059 wrap with one `["p", <hex>]` tag and
/// empty content, for a 10-digit `created_at`.
const WRAP_JSON_OVERHEAD: usize = 417;
/// x coordinate of the secp256k1 generator: a valid x-only key that stands in
/// for the signer's when only the serialized width matters.
const WIDTH_PROBE_KEY: [u8; 32] = [
    0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
    0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
];

/// Canonical public event identities established by one successful Welcome peel.
/// The rumor ID is computed from authenticated fields, never read from the
/// optional, self-reported ID on an unsigned rumor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WelcomePeelProvenance {
    pub rumor_event_id: [u8; 32],
    pub key_package_event_id: Option<[u8; 32]>,
    pub key_package_ref: Option<Vec<u8>>,
}

/// A gift wrap to the account, opened once.
#[derive(Debug)]
pub enum AccountGiftWrap {
    /// A Welcome rumor, peeled and validated.
    Welcome(Box<PeeledMessage>, WelcomePeelProvenance),
    /// A private recovery control, authenticated and validated, not a Welcome.
    GroupRecovery(Box<PeeledMessage>),
    /// Any other rumor. NIP-59 verified the wrap and seal and matched the
    /// rumor's author to the seal's; nothing else about it is checked.
    Other(Box<UnwrappedGift>),
}

impl AccountGiftWrap {
    /// The Welcome or private recovery control, with provenance only for a Welcome.
    pub fn into_welcome(
        self,
    ) -> Result<(PeeledMessage, Option<WelcomePeelProvenance>), PeelerError> {
        match self {
            Self::Welcome(peeled, provenance) => Ok((*peeled, Some(provenance))),
            Self::GroupRecovery(peeled) => Ok((*peeled, None)),
            Self::Other(unwrapped) => Err(PeelerError::Malformed(format!(
                "expected Marmot welcome rumor kind {KIND_MARMOT_PQ_WELCOME_RUMOR} or {KIND_MARMOT_WELCOME_RUMOR}, got {}",
                u16::from(unwrapped.rumor.kind)
            ))),
        }
    }
}

/// Nostr implementation of the account-inbox sealer. It holds the account
/// signer, which may be remote, and the clock that stamps rumors.
#[derive(Clone)]
pub struct NostrInboxSealer {
    signer: Arc<dyn MarmotNostrSigner>,
    clock: Arc<dyn WallClock>,
    wrap_key_source: Option<Arc<dyn WelcomeWrapKeySource>>,
    welcome_receive_policy: WelcomeReceivePolicy,
}

impl fmt::Debug for NostrInboxSealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NostrInboxSealer").finish_non_exhaustive()
    }
}

impl NostrInboxSealer {
    /// Seal and unseal with `signer`; stamp rumors with `clock`.
    pub fn new(signer: Arc<dyn MarmotNostrSigner>, clock: Arc<dyn WallClock>) -> Self {
        Self {
            signer,
            clock,
            wrap_key_source: None,
            welcome_receive_policy: WelcomeReceivePolicy::Transitional,
        }
    }

    /// Configure the local `0x8014` wrap-key source used to open `kind 442`
    /// (`MarmotPqWelcomeV1`) Welcome deliveries.
    #[must_use]
    pub fn with_welcome_wrap_key_source(
        mut self,
        wrap_key_source: Arc<dyn WelcomeWrapKeySource>,
    ) -> Self {
        self.wrap_key_source = Some(wrap_key_source);
        self
    }

    /// Configure whether legacy classical `kind 444` Welcomes are accepted
    /// alongside `kind 442` (`Transitional`, default) or rejected (`StrictPqOnly`).
    #[must_use]
    pub fn with_welcome_receive_policy(
        mut self,
        welcome_receive_policy: WelcomeReceivePolicy,
    ) -> Self {
        self.welcome_receive_policy = welcome_receive_policy;
        self
    }

    /// Unseal once and return public Welcome IDs only for authenticated Welcomes.
    /// Account-control rumors have no Welcome provenance. [`InboxSealer::unseal`]
    /// discards this metadata without repeating decryption.
    pub async fn unseal_with_provenance(
        &self,
        msg: &TransportMessage,
    ) -> Result<(PeeledMessage, Option<WelcomePeelProvenance>), PeelerError> {
        self.open_account_gift_wrap(msg).await?.into_welcome()
    }

    /// Open a gift wrap to the account once. A Welcome rumor is peeled as
    /// [`Self::unseal_with_provenance`] peels it; any other rumor comes
    /// back opened and unread, for the caller to read under its own rules
    /// (device pairing's, for one).
    pub async fn open_account_gift_wrap(
        &self,
        msg: &TransportMessage,
    ) -> Result<AccountGiftWrap, PeelerError> {
        let signer = &self.signer;
        let event = NostrTransportEvent::from_transport_message(msg).map_err(to_peeler_error)?;
        if event.kind != KIND_NIP59_GIFT_WRAP {
            return Err(PeelerError::Malformed(format!(
                "expected kind {KIND_NIP59_GIFT_WRAP}, got {}",
                event.kind
            )));
        }
        ensure_welcome_routing_matches(&event, msg)?;
        let recipient = event
            .single_tag_value(RECIPIENT_TAG)
            .map_err(to_peeler_error)?;
        let recipient =
            decode_hex_exact("recipient p tag", recipient, 32).map_err(to_peeler_error)?;
        ensure_event_identity_matches(&event, msg)?;
        if event.sig.is_none() {
            return Err(PeelerError::InvalidSignature);
        }
        // NIP-59 verifies the outer event and seal. Decode the original payload
        // directly instead of rebuilding and verifying the DTO a second time.
        let gift_wrap =
            Event::from_json(&msg.payload).map_err(|_| PeelerError::InvalidSignature)?;
        let unwrapped =
            crate::nip59::extract_verified_rumor_async(signer.clone(), &gift_wrap).await?;

        // The outer carrier carries no recovery discriminator. Only the verified
        // seal author's authenticated inner kind and singleton version dispatch.
        if unwrapped.rumor.kind == Kind::Custom(KIND_MDK_GROUP_RECOVERY_RUMOR) {
            let local = signer
                .get_public_key()
                .await
                .map_err(|_| PeelerError::DecryptFailed)?;
            if recipient.as_slice() != local.as_bytes() {
                return Err(PeelerError::WrongRecipient);
            }
            if msg.payload.len() > MAX_GROUP_RECOVERY_EVENT_BYTES {
                return Err(PeelerError::Malformed(
                    "recovery carrier exceeds limit".into(),
                ));
            }
            let protocol = rumor_single_tag(&unwrapped.rumor, GROUP_RECOVERY_PROTOCOL_TAG)?;
            if protocol.len() != 2 || protocol[1] != GROUP_RECOVERY_PROTOCOL_VERSION {
                return Err(PeelerError::Malformed(
                    "invalid authenticated recovery protocol tag".into(),
                ));
            }
            let inner_recipient = rumor_single_tag(&unwrapped.rumor, RECIPIENT_TAG)?;
            if inner_recipient.len() != 2
                || decode_hex_exact("recovery recipient", &inner_recipient[1], 32)
                    .map_err(to_peeler_error)?
                    != recipient
            {
                return Err(PeelerError::WrongRecipient);
            }
            let message = GroupRecoveryMessage::decode(unwrapped.rumor.content.as_bytes())?;
            return Ok(AccountGiftWrap::GroupRecovery(Box::new(PeeledMessage {
                id: msg.id.clone(),
                group_id: None,
                sender: None,
                content: PeeledContent::GroupRecovery {
                    recovery: Box::new(AuthenticatedGroupRecovery {
                        sender: MemberId::new(unwrapped.sender.to_bytes().to_vec()),
                        message,
                    }),
                },
                origin: msg.clone(),
            })));
        }
        if unwrapped.rumor.kind == Kind::Custom(KIND_MARMOT_PQ_WELCOME_RUMOR) {
            let local = signer
                .get_public_key()
                .await
                .map_err(|_| PeelerError::DecryptFailed)?;
            if recipient.as_slice() != local.as_bytes() {
                return Err(PeelerError::WrongRecipient);
            }
            if !unwrapped.rumor.tags.is_empty() {
                return Err(PeelerError::Malformed(
                    "PQ welcome rumor must carry empty tags".into(),
                ));
            }
            let envelope = BASE64_STANDARD
                .decode(unwrapped.rumor.content.as_bytes())
                .map_err(|e| {
                    PeelerError::Malformed(format!("PQ welcome rumor content is not base64: {e}"))
                })?;
            let parsed = crate::pq_welcome::parse_pq_welcome_v1_envelope(&envelope)?;
            let wrap_keys = match &self.wrap_key_source {
                Some(source) => source.local_welcome_wrap_keys()?,
                None => Vec::new(),
            };
            let opened = crate::pq_welcome::try_open_parsed_pq_welcome_v1(
                &local,
                parsed,
                &wrap_keys,
                self.clock.now(),
            )?;
            let rumor_event_id = unwrapped.rumor.compute_id().to_bytes();
            return Ok(AccountGiftWrap::Welcome(
                Box::new(PeeledMessage {
                    id: msg.id.clone(),
                    group_id: None,
                    sender: None,
                    content: PeeledContent::Welcome {
                        created_at: None,
                        bytes: opened.bytes,
                        key_package_event_id: None,
                        key_package_ref: None,
                        ratchet_tree_reference: opened.ratchet_tree_reference,
                        pq_welcome: Some(PqWelcomeProvenance {
                            delivery_kind: opened.delivery_kind,
                            key_package_ref: opened.key_package_ref.clone(),
                        }),
                    },
                    origin: msg.clone(),
                }),
                WelcomePeelProvenance {
                    rumor_event_id,
                    key_package_event_id: None,
                    key_package_ref: Some(opened.key_package_ref),
                },
            ));
        }
        if unwrapped.rumor.kind != Kind::Custom(KIND_MARMOT_WELCOME_RUMOR) {
            return Ok(AccountGiftWrap::Other(Box::new(unwrapped)));
        }
        if self.welcome_receive_policy == WelcomeReceivePolicy::StrictPqOnly {
            return Err(PeelerError::LegacyWelcomeRejected);
        }

        // NIP-59 verifies the signed gift wrap and seal and matches the rumor
        // author to the seal. It does not verify UnsignedEvent.id; compute the
        // canonical ID from those authenticated rumor fields instead.
        let rumor_event_id = unwrapped.rumor.compute_id().to_bytes();
        // spec/transports/nostr.md & spec/features/group-reinit.md — the kind-444
        // welcome rumor links either via `e` (published KeyPackage event id) OR
        // via `i` (unpublished `ReInit` KeyPackageRef), never both and never neither,
        // and carries the group relay list. All routing-significant tags forbid
        // duplicates (#709).
        let e_tag = rumor_optional_single_tag_value(&unwrapped.rumor, KEY_PACKAGE_EVENT_TAG)?;
        let i_tag = rumor_optional_single_tag_value(&unwrapped.rumor, KEY_PACKAGE_REF_TAG)?;
        let (key_package_event_id, key_package_ref) = match (e_tag, i_tag) {
            (Some(_), Some(_)) => {
                return Err(PeelerError::Malformed(
                    "welcome rumor cannot contain both e and i tags".into(),
                ));
            }
            (None, None) => {
                return Err(PeelerError::Malformed(
                    "welcome rumor must contain either an e or an i tag".into(),
                ));
            }
            (Some(e_val), None) => {
                let bytes: [u8; 32] = decode_hex_exact("welcome e tag", e_val, 32)
                    .map_err(to_peeler_error)?
                    .try_into()
                    .map_err(|_| PeelerError::Malformed("welcome e tag is not 32 bytes".into()))?;
                (Some(bytes), None)
            }
            (None, Some(i_val)) => {
                let bytes = decode_lowercase_hex_bounded(
                    "welcome i tag",
                    i_val,
                    1,
                    MAX_KEY_PACKAGE_REF_LEN,
                )?;
                (None, Some(bytes))
            }
        };
        let relays = rumor_single_tag_values(&unwrapped.rumor, WELCOME_RELAYS_TAG)?;
        validate_welcome_relays(&relays).map_err(PeelerError::Malformed)?;
        let ratchet_tree_reference = extract_welcome_ratchet_tree_reference(&unwrapped.rumor)?;

        let welcome_bytes = BASE64_STANDARD
            .decode(unwrapped.rumor.content.as_bytes())
            .map_err(|e| {
                PeelerError::Malformed(format!("welcome rumor content is not base64: {e}"))
            })?;
        if welcome_bytes.is_empty() {
            return Err(PeelerError::Malformed(
                "welcome rumor contained empty MLS welcome bytes".into(),
            ));
        }

        Ok(AccountGiftWrap::Welcome(
            Box::new(PeeledMessage {
                id: msg.id.clone(),
                group_id: None,
                sender: Some(MemberId::new(unwrapped.sender.to_bytes().to_vec())),
                content: PeeledContent::Welcome {
                    created_at: Some(cgka_traits::Timestamp(unwrapped.rumor.created_at.as_secs())),
                    bytes: welcome_bytes,
                    key_package_event_id: key_package_event_id
                        .map(|id| MessageId::new(id.to_vec())),
                    key_package_ref: key_package_ref.clone(),
                    ratchet_tree_reference,
                    pq_welcome: None,
                },
                origin: msg.clone(),
            }),
            WelcomePeelProvenance {
                rumor_event_id,
                key_package_event_id,
                key_package_ref,
            },
        ))
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl InboxSealer for NostrInboxSealer {
    async fn unseal(&self, msg: &TransportMessage) -> Result<PeeledMessage, PeelerError> {
        self.unseal_with_provenance(msg)
            .await
            .map(|(peeled, _)| peeled)
    }

    async fn seal_welcome(
        &self,
        welcome: &OutboundWelcome,
    ) -> Result<TransportMessage, PeelerError> {
        self.seal_welcome_with_pow(welcome, 0).await
    }

    async fn seal_welcome_with_pow(
        &self,
        welcome: &OutboundWelcome,
        pow_difficulty: u8,
    ) -> Result<TransportMessage, PeelerError> {
        self.seal_welcome_for_pow(welcome, pow_difficulty)
            .await
            .map(|(message, _)| message)
    }

    async fn seal_welcome_for_pow(
        &self,
        welcome: &OutboundWelcome,
        pow_difficulty: u8,
    ) -> Result<(TransportMessage, Option<Vec<u8>>), PeelerError> {
        let Some(metadata) = &welcome.metadata else {
            return Err(PeelerError::MissingContext {
                label: "welcome_metadata".into(),
            });
        };
        let payload = &welcome.payload;
        if !payload.aad.is_empty() {
            return Err(PeelerError::WrapFailed(
                "Nostr welcome wrap does not currently encode payload AAD".into(),
            ));
        }
        if payload.ciphertext.is_empty() {
            return Err(PeelerError::WrapFailed(
                "welcome payload cannot be empty".into(),
            ));
        }
        let recipient_pubkey = recipient_pubkey(&welcome.recipient)?;
        if let Some(pq_wrap) = &metadata.pq_wrap {
            let envelope = crate::pq_welcome::seal_pq_welcome_v1(
                &recipient_pubkey,
                pq_wrap,
                &payload.ciphertext,
                metadata.ratchet_tree_reference.as_ref(),
            )?;
            let content = BASE64_STANDARD.encode(&envelope);
            let (gift_wrap, _) = crate::nip59::gift_wrap_rumor_ephemeral_with_pow(
                Kind::Custom(KIND_MARMOT_PQ_WELCOME_RUMOR),
                content,
                recipient_pubkey,
                pow_difficulty,
            )
            .await?;
            let event =
                NostrTransportEvent::from_nostr_event(&gift_wrap).map_err(to_peeler_error)?;
            let message = event.to_transport_message().map_err(to_peeler_error)?;
            let rewrap = PqWelcomeRewrapMaterial {
                pq_welcome_rewrap_v1: 1,
                target: pq_wrap.clone(),
                mls_welcome: payload.ciphertext.clone(),
                ratchet_tree_reference: metadata.ratchet_tree_reference.clone(),
            }
            .encode_binary()?;
            return Ok((message, Some(rewrap)));
        }
        let sender_pubkey = self
            .signer
            .get_public_key()
            .await
            .map_err(|e| PeelerError::WrapFailed(format!("signer public key: {e}")))?;
        // Outbound parity with `unseal`: never emit a relays tag this sealer
        // would reject on ingest (#392). Legacy kind-444 Welcomes keep the
        // exact clock because receivers compare `rumor.created_at` against
        // local forget cutoffs (`check_pre_join_reset_and_quarantine`) and
        // `welcome_floor`; kind-442 PQ Welcomes already randomize theirs.
        let relay_strs: Vec<&str> = metadata.relays.iter().map(|relay| relay.as_str()).collect();
        validate_welcome_relays(&relay_strs).map_err(PeelerError::WrapFailed)?;
        let rumor = welcome_rumor(payload, metadata, self.clock.now().0, sender_pubkey)?;
        let (gift_wrap, seal) = crate::nip59::gift_wrap_rumor_with_seal(
            self.signer.clone(),
            recipient_pubkey,
            rumor,
            pow_difficulty,
        )
        .await?;
        let event = NostrTransportEvent::from_nostr_event(&gift_wrap).map_err(to_peeler_error)?;
        let message = event.to_transport_message().map_err(to_peeler_error)?;
        Ok((message, Some(seal.as_json().into_bytes())))
    }

    async fn rewrap_welcome_with_pow(
        &self,
        message: &TransportMessage,
        rewrap_material: Option<&[u8]>,
        pow_difficulty: u8,
    ) -> Result<Option<TransportMessage>, PeelerError> {
        let Some(material) = rewrap_material else {
            return Ok(None);
        };
        let TransportEnvelope::Welcome { recipient } = &message.envelope else {
            return Err(PeelerError::Malformed(
                "welcome rewrap received non-welcome envelope".into(),
            ));
        };
        let recipient_pubkey = recipient_pubkey(recipient)?;
        let pq_rewrap = if material.starts_with(PQ_WELCOME_REWRAP_MAGIC) {
            Some(PqWelcomeRewrapMaterial::decode_binary(material)?)
        } else {
            serde_json::from_slice::<PqWelcomeRewrapMaterial>(material).ok()
        };
        if let Some(pq_rewrap) = pq_rewrap {
            if pq_rewrap.pq_welcome_rewrap_v1 != 1 {
                return Err(PeelerError::WrapFailed(format!(
                    "unsupported PQ welcome rewrap version {}",
                    pq_rewrap.pq_welcome_rewrap_v1
                )));
            }
            let envelope = crate::pq_welcome::seal_pq_welcome_v1(
                &recipient_pubkey,
                &pq_rewrap.target,
                &pq_rewrap.mls_welcome,
                pq_rewrap.ratchet_tree_reference.as_ref(),
            )?;
            let content = BASE64_STANDARD.encode(&envelope);
            let (gift_wrap, _) = crate::nip59::gift_wrap_rumor_ephemeral_with_pow(
                Kind::Custom(KIND_MARMOT_PQ_WELCOME_RUMOR),
                content,
                recipient_pubkey,
                pow_difficulty,
            )
            .await?;
            let event =
                NostrTransportEvent::from_nostr_event(&gift_wrap).map_err(to_peeler_error)?;
            let rewrapped = event.to_transport_message().map_err(to_peeler_error)?;
            return Ok(Some(rewrapped));
        }
        let seal = Event::from_json(material)
            .map_err(|e| PeelerError::WrapFailed(format!("NIP-59 stored seal decode: {e}")))?;
        let gift_wrap =
            crate::nip59::wrap_seal_with_pow(seal, recipient_pubkey, pow_difficulty).await?;
        let event = NostrTransportEvent::from_nostr_event(&gift_wrap).map_err(to_peeler_error)?;
        let rewrapped = event.to_transport_message().map_err(to_peeler_error)?;
        Ok(Some(rewrapped))
    }

    fn message_pow_difficulty(&self, message: &TransportMessage) -> u8 {
        NostrTransportEvent::from_transport_message(message)
            .map(|event| crate::nip59::nip13_difficulty(&event))
            .unwrap_or(0)
    }

    async fn seal_group_recovery(
        &self,
        message: &GroupRecoveryMessage,
        recipient: &MemberId,
    ) -> Result<TransportMessage, PeelerError> {
        let content = String::from_utf8(message.encode()?)
            .map_err(|_| PeelerError::WrapFailed("invalid recovery JSON".into()))?;
        let sender = self
            .signer
            .get_public_key()
            .await
            .map_err(|_| PeelerError::WrapFailed("recovery signer unavailable".into()))?;
        let receiver = recipient_pubkey(recipient)?;
        let rumor = EventBuilder::new(Kind::Custom(KIND_MDK_GROUP_RECOVERY_RUMOR), content)
            .tags([
                Tag::custom(
                    GROUP_RECOVERY_PROTOCOL_TAG,
                    [GROUP_RECOVERY_PROTOCOL_VERSION],
                ),
                Tag::public_key(receiver),
            ])
            .custom_created_at(crate::nip59::fuzzed_rumor_timestamp(self.clock.now().0))
            .finalize_unsigned(sender);
        let gift_wrap = crate::gift_wrap_rumor(self.signer.clone(), receiver, rumor).await?;
        let event = NostrTransportEvent::from_nostr_event(&gift_wrap).map_err(to_peeler_error)?;
        event.to_transport_message().map_err(to_peeler_error)
    }

    fn sealed_welcome_len(&self, welcome: &OutboundWelcome) -> usize {
        sealed_welcome_event_len(welcome)
    }

    fn sealed_welcome_len_with_pow(&self, welcome: &OutboundWelcome, pow_difficulty: u8) -> usize {
        let base = sealed_welcome_event_len(welcome);
        if base == 0 {
            0
        } else {
            base.saturating_add(crate::nip59::pow_nonce_tag_max_overhead(pow_difficulty))
        }
    }

    fn sealed_welcome_content_len(&self, welcome: &OutboundWelcome) -> usize {
        sealed_welcome_content_len(welcome)
    }
}

/// Exact `event.content` byte length of the kind-1059 event
/// [`InboxSealer::seal_welcome`] produces for `welcome`, computed without the
/// signer. `0` when `welcome` has no metadata or cannot be sealed.
pub fn sealed_welcome_content_len(welcome: &OutboundWelcome) -> usize {
    let Some(metadata) = &welcome.metadata else {
        return 0;
    };
    if let Some(pq_wrap) = &metadata.pq_wrap {
        if !welcome.payload.aad.is_empty() || welcome.payload.ciphertext.is_empty() {
            return 0;
        }
        if crate::pq_welcome::validate_wrap_target(pq_wrap).is_err() {
            return 0;
        }
        return pq_welcome_content_len(
            welcome.payload.ciphertext.len(),
            metadata.ratchet_tree_reference.as_ref(),
        );
    }
    let author = PublicKey::from_slice(&WIDTH_PROBE_KEY).expect("the generator is a valid key");
    let Ok(mut rumor) = welcome_rumor(&welcome.payload, metadata, 1_000_000_000, author) else {
        return 0;
    };
    rumor.ensure_id();
    let rumor_len = rumor.as_json().len();
    let seal_len = SEAL_JSON_OVERHEAD + nip44_payload_len(rumor_len);
    nip44_payload_len(seal_len)
}

/// Exact JSON byte length of the kind-1059 event [`InboxSealer::seal_welcome`]
/// produces for `welcome`, computed without the signer. `0` when `welcome` has
/// no metadata, since such a Welcome cannot be sealed.
///
/// Exact while the rumor, seal and wrap `created_at` values each have ten
/// decimal digits (2001-09-09 to 2286-11-20). That covers the NIP-59 seal and
/// wrap timestamps (now minus up to two days) and any plausible clock.
pub fn sealed_welcome_event_len(welcome: &OutboundWelcome) -> usize {
    let content_len = sealed_welcome_content_len(welcome);
    if content_len == 0 {
        0
    } else {
        WRAP_JSON_OVERHEAD + content_len
    }
}

/// Exact `event.content` byte length of the kind-1059 event that carries an MLS
/// Welcome of `mls_welcome_len` bytes in a kind 442 `MarmotPqWelcomeV1` rumor,
/// with `ratchet_tree` when the Welcome names its tree by reference. `0` when
/// the length is out of range.
fn pq_welcome_content_len(
    mls_welcome_len: usize,
    ratchet_tree: Option<&RatchetTreeReference>,
) -> usize {
    let Ok(bin_len) = crate::pq_welcome::pq_welcome_v1_encoded_len(mls_welcome_len, ratchet_tree)
    else {
        return 0;
    };
    let author = PublicKey::from_slice(&WIDTH_PROBE_KEY).expect("the generator is a valid key");
    let mut rumor = EventBuilder::new(
        Kind::Custom(KIND_MARMOT_PQ_WELCOME_RUMOR),
        "A".repeat(bin_len.div_ceil(3) * 4),
    )
    .custom_created_at(NostrTimestamp::from_secs(1_000_000_000))
    .finalize_unsigned(author);
    rumor.ensure_id();
    let rumor_len = rumor.as_json().len();
    let seal_len = SEAL_JSON_OVERHEAD + nip44_payload_len(rumor_len);
    nip44_payload_len(seal_len)
}

/// Exact JSON byte length of the kind-1059 event that carries an MLS Welcome
/// of `mls_welcome_len` bytes in a kind 442 `MarmotPqWelcomeV1` rumor, with
/// `ratchet_tree` when the Welcome names its tree by reference: what
/// [`sealed_welcome_event_len`] returns for a Welcome bound to a `0x8014`
/// wrap key. `0` when the length is out of range.
pub fn pq_welcome_event_len(
    mls_welcome_len: usize,
    ratchet_tree: Option<&RatchetTreeReference>,
) -> usize {
    let content_len = pq_welcome_content_len(mls_welcome_len, ratchet_tree);
    if content_len == 0 {
        0
    } else {
        WRAP_JSON_OVERHEAD + content_len
    }
}

/// Base64 length of a NIP-44 v2 payload for an `n`-byte plaintext: version,
/// nonce, length prefix, padded plaintext and MAC.
fn nip44_payload_len(n: usize) -> usize {
    let prefix = if n < 65_536 { 2 } else { 6 };
    let padded = if n <= 32 {
        32
    } else {
        let next_power = n.next_power_of_two();
        let chunk = if next_power <= 256 {
            32
        } else {
            next_power / 8
        };
        chunk * n.div_ceil(chunk)
    };
    (1 + 32 + prefix + padded + 32).div_ceil(3) * 4
}

/// The kind-444 rumor a Welcome is sealed in. Enforces mutual exclusion between
/// `e` (`key_package_event_id`) and `i` (`key_package_ref`).
fn welcome_rumor(
    payload: &EncryptedPayload,
    metadata: &WelcomeMetadata,
    created_at: u64,
    author: PublicKey,
) -> Result<UnsignedEvent, PeelerError> {
    let key_package_tag = match (
        metadata.key_package_event_id.as_slice().is_empty(),
        metadata.key_package_ref.as_deref(),
    ) {
        (true, Some(kp_ref)) => {
            if kp_ref.is_empty() || kp_ref.len() > MAX_KEY_PACKAGE_REF_LEN {
                return Err(PeelerError::WrapFailed(format!(
                    "welcome key_package_ref must be 1..={MAX_KEY_PACKAGE_REF_LEN} bytes"
                )));
            }
            Tag::custom(KEY_PACKAGE_REF_TAG, [hex::encode(kp_ref)])
        }
        (false, None) => Tag::custom(
            KEY_PACKAGE_EVENT_TAG,
            [hex::encode(metadata.key_package_event_id.as_slice())],
        ),
        (false, Some(_)) => {
            return Err(PeelerError::WrapFailed(
                "welcome metadata cannot carry both key_package_event_id and key_package_ref"
                    .into(),
            ));
        }
        (true, None) => {
            return Err(PeelerError::WrapFailed(
                "welcome metadata must carry either key_package_event_id or key_package_ref".into(),
            ));
        }
    };
    let mut tags = vec![
        key_package_tag,
        Tag::custom(
            WELCOME_RELAYS_TAG,
            metadata.relays.iter().map(|relay| relay.as_str()),
        ),
    ];
    if let Some(reference) = &metadata.ratchet_tree_reference {
        let fields = reference
            .to_tag_fields()
            .map_err(|err| PeelerError::WrapFailed(err.to_owned()))?;
        tags.push(Tag::custom(RATCHET_TREE_TAG, fields));
    }
    Ok(EventBuilder::new(
        Kind::Custom(KIND_MARMOT_WELCOME_RUMOR),
        BASE64_STANDARD.encode(&payload.ciphertext),
    )
    .tags(tags)
    .custom_created_at(NostrTimestamp::from_secs(created_at))
    .finalize_unsigned(author))
}

fn rumor_optional_single_tag_value<'a>(
    rumor: &'a UnsignedEvent,
    name: &str,
) -> Result<Option<&'a str>, PeelerError> {
    let mut matches = rumor.tags.iter().filter_map(|tag| {
        let slice = tag.as_slice();
        match slice.first() {
            Some(tag_name) if tag_name == name => Some(slice),
            _ => None,
        }
    });
    let Some(first) = matches.next() else {
        return Ok(None);
    };
    if matches.next().is_some() {
        return Err(PeelerError::Malformed(format!(
            "welcome rumor must contain at most one {name} tag"
        )));
    }
    first
        .get(1)
        .map(|val| Some(val.as_str()))
        .ok_or_else(|| PeelerError::Malformed(format!("welcome rumor {name} tag has no value")))
}

fn decode_lowercase_hex_bounded(
    label: &str,
    value: &str,
    min_bytes: usize,
    max_bytes: usize,
) -> Result<Vec<u8>, PeelerError> {
    if !value
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(PeelerError::Malformed(format!(
            "{label} must be lowercase hex"
        )));
    }
    let bytes = hex::decode(value)
        .map_err(|_| PeelerError::Malformed(format!("{label} has invalid hex encoding")))?;
    if bytes.len() < min_bytes || bytes.len() > max_bytes {
        return Err(PeelerError::Malformed(format!(
            "{label} must be {min_bytes} to {max_bytes} bytes, got {}",
            bytes.len()
        )));
    }
    Ok(bytes)
}

fn recipient_pubkey(recipient: &MemberId) -> Result<PublicKey, PeelerError> {
    PublicKey::from_slice(recipient.as_slice()).map_err(|e| {
        PeelerError::WrapFailed(format!("recipient MemberId is not a Nostr pubkey: {e}"))
    })
}

/// Exactly one `[name, ...]` tag on an unwrapped NIP-59 rumor.
///
/// Boundary validation contract (#709): routing-significant rumor tags are
/// single-valued, so a missing tag and a duplicate tag are both rejected
/// instead of first-matched, mirroring `single_tag_value` on the outer event.
fn rumor_single_tag<'a>(rumor: &'a UnsignedEvent, name: &str) -> Result<&'a [String], PeelerError> {
    let mut matches = rumor.tags.iter().filter_map(|tag| {
        let slice = tag.as_slice();
        match slice.first() {
            Some(tag_name) if tag_name == name => Some(slice),
            _ => None,
        }
    });
    let first = matches
        .next()
        .ok_or_else(|| PeelerError::Malformed(format!("welcome rumor is missing {name} tag")))?;
    if matches.next().is_some() {
        return Err(PeelerError::Malformed(format!(
            "welcome rumor must contain exactly one {name} tag"
        )));
    }
    Ok(first)
}

/// Value of the single `[name, value]` tag on an unwrapped NIP-59 rumor.
#[cfg(test)]
fn rumor_single_tag_value<'a>(
    rumor: &'a UnsignedEvent,
    name: &str,
) -> Result<&'a str, PeelerError> {
    rumor_single_tag(rumor, name)?
        .get(1)
        .map(String::as_str)
        .ok_or_else(|| PeelerError::Malformed(format!("welcome rumor {name} tag has no value")))
}

/// All values of the single `[name, value, ...]` tag on an unwrapped NIP-59
/// rumor. The tag itself must appear exactly once; its values stay multi.
fn rumor_single_tag_values<'a>(
    rumor: &'a UnsignedEvent,
    name: &str,
) -> Result<Vec<&'a str>, PeelerError> {
    Ok(rumor_single_tag(rumor, name)?
        .iter()
        .skip(1)
        .map(String::as_str)
        .collect())
}

/// Content-validate welcome `relays` values on both seal and unseal (#392):
/// bounded count, bounded per-entry length, and well-formed ws/wss relay URLs
/// via [`RelayUrl::parse`]. The relay strings are attacker-controlled on
/// ingest, so error messages carry only aggregate values, never the URL.
fn validate_welcome_relays(relays: &[&str]) -> Result<(), String> {
    if relays.is_empty() {
        return Err("welcome relays tag must contain at least one relay".into());
    }
    if relays.len() > MAX_WELCOME_RELAYS {
        return Err(format!(
            "welcome relays tag lists {} relays, limit is {MAX_WELCOME_RELAYS}",
            relays.len()
        ));
    }
    for relay in relays {
        if relay.len() > MAX_WELCOME_RELAY_URL_LEN {
            return Err(format!(
                "welcome relay URL is {} bytes, limit is {MAX_WELCOME_RELAY_URL_LEN}",
                relay.len()
            ));
        }
        if RelayUrl::parse(relay).is_err() {
            return Err("welcome relay is not a valid ws/wss relay URL".into());
        }
    }
    Ok(())
}

/// Extract and strictly validate the optional singleton `ratchet_tree` tag on
/// a kind-444 Welcome rumor (`transports/nostr.md`).
fn extract_welcome_ratchet_tree_reference(
    rumor: &UnsignedEvent,
) -> Result<Option<RatchetTreeReference>, PeelerError> {
    let mut matches = rumor.tags.iter().filter_map(|tag| {
        let slice = tag.as_slice();
        (slice.first().map(String::as_str) == Some(RATCHET_TREE_TAG)).then_some(slice)
    });
    let Some(fields) = matches.next() else {
        return Ok(None);
    };
    if matches.next().is_some() {
        return Err(PeelerError::Malformed(
            "welcome rumor must contain at most one ratchet_tree tag".into(),
        ));
    }
    // ["ratchet_tree", "1", <blob_sha256>, <blob_size>, <available_until>, <locator>, ...]
    if !(6..=5 + RATCHET_TREE_MAX_LOCATORS).contains(&fields.len()) {
        return Err(PeelerError::Malformed(
            "welcome ratchet_tree tag has invalid field count".into(),
        ));
    }
    if fields[1] != "1" {
        return Err(PeelerError::Malformed(
            "welcome ratchet_tree tag has unsupported version".into(),
        ));
    }
    let blob_sha256 = parse_lowercase_hex_32(&fields[2])?;
    let blob_size = parse_strict_u32(&fields[3])?;
    if blob_size < RATCHET_TREE_MIN_BLOB_SIZE {
        return Err(PeelerError::Malformed(
            "welcome ratchet_tree blob_size is below minimum".into(),
        ));
    }
    let available_until = parse_strict_u64(&fields[4])?;
    let mut locators = Vec::with_capacity(fields.len() - 5);
    for raw in &fields[5..] {
        let Some((kind, value)) = raw.split_once(' ') else {
            return Err(PeelerError::Malformed(
                "welcome ratchet_tree locator is missing separator".into(),
            ));
        };
        locators.push(RatchetTreeLocator {
            kind: kind.to_owned(),
            value: value.to_owned(),
        });
    }
    let reference = RatchetTreeReference {
        version: RATCHET_TREE_REFERENCE_VERSION,
        blob_sha256,
        blob_size,
        available_until,
        locators,
    };
    reference
        .validate()
        .map_err(|err| PeelerError::Malformed(err.to_owned()))?;
    Ok(Some(reference))
}

fn parse_lowercase_hex_32(raw: &str) -> Result<[u8; 32], PeelerError> {
    if raw.len() != 64
        || !raw
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(PeelerError::Malformed(
            "welcome ratchet_tree blob_sha256 must be 64 lowercase hex chars".into(),
        ));
    }
    let bytes = hex::decode(raw).map_err(|_| {
        PeelerError::Malformed("welcome ratchet_tree blob_sha256 is invalid hex".into())
    })?;
    bytes.try_into().map_err(|_| {
        PeelerError::Malformed("welcome ratchet_tree blob_sha256 is not 32 bytes".into())
    })
}

fn parse_strict_u32(raw: &str) -> Result<u32, PeelerError> {
    if raw.is_empty() || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PeelerError::Malformed(
            "welcome ratchet_tree blob_size must be a canonical unsigned decimal integer".into(),
        ));
    }
    raw.parse::<u32>().map_err(|_| {
        PeelerError::Malformed("welcome ratchet_tree blob_size must fit in u32".into())
    })
}

fn parse_strict_u64(raw: &str) -> Result<u64, PeelerError> {
    if raw.is_empty()
        || (raw.starts_with('0') && raw.len() > 1)
        || !raw.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(PeelerError::Malformed(
            "welcome ratchet_tree available_until must be a canonical unsigned decimal integer"
                .into(),
        ));
    }
    raw.parse::<u64>().map_err(|_| {
        PeelerError::Malformed("welcome ratchet_tree available_until must fit in u64".into())
    })
}

fn ensure_welcome_routing_matches(
    event: &NostrTransportEvent,
    msg: &TransportMessage,
) -> Result<(), PeelerError> {
    let event_recipient = event
        .single_tag_value(RECIPIENT_TAG)
        .map_err(to_peeler_error)
        .and_then(|p| decode_hex_exact("recipient p tag", p, 32).map_err(to_peeler_error))?;
    match &msg.envelope {
        TransportEnvelope::Welcome { recipient } if recipient.as_slice() == event_recipient => {
            Ok(())
        }
        TransportEnvelope::Welcome { .. } => Err(PeelerError::WrongRecipient),
        TransportEnvelope::GroupMessage { .. } => Err(PeelerError::Malformed(
            "welcome peeler received group envelope".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cgka_traits::{Timestamp, TransportEndpoint};
    use nostr::nips::nip59::GiftWrapBuilder;
    use nostr::prelude::{FinalizeEvent, Keys};
    use rand::{Rng, RngCore, SeedableRng, rngs::StdRng};

    const FIXED_CREATED_AT: Timestamp = Timestamp(1_700_000_321);

    struct FixedClock(Timestamp);

    impl WallClock for FixedClock {
        fn now(&self) -> Timestamp {
            self.0
        }

        fn now_ms(&self) -> u64 {
            self.0.0 * 1_000
        }
    }

    fn sealer(keys: &Keys) -> NostrInboxSealer {
        NostrInboxSealer::new(
            Arc::new(keys.clone()),
            Arc::new(FixedClock(FIXED_CREATED_AT)),
        )
    }

    fn outbound(
        recipient: &MemberId,
        ciphertext: Vec<u8>,
        metadata: WelcomeMetadata,
    ) -> OutboundWelcome {
        OutboundWelcome {
            local_id: MessageId::new([0x01; 32]),
            recipient: recipient.clone(),
            payload: EncryptedPayload {
                ciphertext,
                aad: vec![],
            },
            metadata: Some(metadata),
        }
    }

    /// The length the size check uses before sealing is the length of the
    /// event sealing produces, across both NIP-44 length prefixes, every
    /// padding chunk size, and relay lists of any length.
    #[tokio::test]
    async fn sealed_len_matches_sealed_event_json() {
        let mut rng = StdRng::seed_from_u64(3498);
        let sender = NostrInboxSealer::new(
            Arc::new(Keys::generate()),
            Arc::new(FixedClock(Timestamp(1_700_000_000))),
        );
        for case in 0..256 {
            let mut ciphertext = vec![0; rng.gen_range(1..=70_000)];
            rng.fill_bytes(&mut ciphertext);
            let relays = (0..rng.gen_range(1..=16))
                .map(|_| {
                    let host: String = (0..rng.gen_range(1..=400))
                        .map(|_| char::from(rng.gen_range(b'a'..=b'z')))
                        .collect();
                    TransportEndpoint(format!("wss://{host}.example"))
                })
                .collect();
            let mut key_package_event_id = [0; 32];
            rng.fill_bytes(&mut key_package_event_id);
            let recipient = MemberId::new(Keys::generate().public_key().to_bytes().to_vec());
            let welcome = outbound(
                &recipient,
                ciphertext,
                WelcomeMetadata::published(MessageId::new(key_package_event_id), relays),
            );

            let sealed = sender.seal_welcome(&welcome).await.expect("seal succeeds");

            assert_eq!(
                sealed.payload.len(),
                sealed_welcome_event_len(&welcome),
                "case {case}"
            );
        }
    }

    #[tokio::test]
    async fn welcome_wrap_and_peel_round_trips_mls_welcome_bytes() {
        let sender = sender_keys();
        let receiver = receiver_keys();
        let recipient = MemberId::new(receiver.public_key().to_bytes().to_vec());
        let sender_peeler = sealer(&sender);
        let receiver_peeler = sealer(&receiver);

        let wrapped = sender_peeler
            .seal_welcome(&outbound(
                &recipient,
                b"mls welcome bytes".to_vec(),
                sample_welcome_metadata(),
            ))
            .await
            .expect("wrap succeeds");

        assert!(matches!(
            wrapped.envelope,
            TransportEnvelope::Welcome {
                ref recipient,
            } if recipient.as_slice() == receiver.public_key().as_bytes()
        ));
        let event = NostrTransportEvent::from_transport_message(&wrapped).unwrap();
        assert_eq!(event.kind, KIND_NIP59_GIFT_WRAP);
        assert!(event.sig.is_some());
        assert_eq!(
            event.tag_value("p"),
            Some(receiver.public_key().to_hex().as_str())
        );

        let peeled = receiver_peeler
            .unseal(&wrapped)
            .await
            .expect("peel succeeds");

        assert_eq!(peeled.id, wrapped.id);
        assert_eq!(
            peeled.sender,
            Some(MemberId::new(sender.public_key().to_bytes().to_vec()))
        );
        assert_eq!(
            peeled.content,
            PeeledContent::Welcome {
                created_at: Some(FIXED_CREATED_AT),
                bytes: b"mls welcome bytes".to_vec(),
                // The engine decides from the `e` claim whether the delivery
                // is addressed to this device, so it travels with the bytes.
                key_package_event_id: Some(sample_welcome_metadata().key_package_event_id),
                ratchet_tree_reference: None,
                key_package_ref: None,
                pq_welcome: None,
            }
        );
    }

    /// A one-invitee Welcome into a group of about 150 members carries about
    /// 55 KB of MLS bytes. Its rumor and its seal both reach 65,536 bytes, so
    /// both NIP-44 layers need the extended length prefix (#2335).
    #[tokio::test]
    async fn welcome_wrap_and_peel_round_trip_nip44_extended_length_payloads() {
        let sender = sender_keys();
        let receiver = receiver_keys();
        let recipient = MemberId::new(receiver.public_key().to_bytes().to_vec());
        let welcome: Vec<u8> = (0..55_176u32).map(|i| i as u8).collect();

        let wrapped = sealer(&sender)
            .seal_welcome(&outbound(
                &recipient,
                welcome.clone(),
                sample_welcome_metadata(),
            ))
            .await
            .expect("wrap succeeds");

        let gift_wrap = NostrTransportEvent::from_transport_message(&wrapped)
            .unwrap()
            .to_verified_nostr_event()
            .unwrap();
        let seal_json = nostr::nips::nip44::decrypt(
            receiver.secret_key(),
            &gift_wrap.pubkey,
            &gift_wrap.content,
        )
        .unwrap();
        assert_nip44_extended_length(&gift_wrap.content, seal_json.len());
        let seal = Event::from_json(&seal_json).unwrap();
        let rumor_json =
            nostr::nips::nip44::decrypt(receiver.secret_key(), &seal.pubkey, &seal.content)
                .unwrap();
        assert_nip44_extended_length(&seal.content, rumor_json.len());

        let peeled = sealer(&receiver)
            .unseal(&wrapped)
            .await
            .expect("peel succeeds");
        assert!(matches!(
            peeled.content,
            PeeledContent::Welcome { ref bytes, .. } if *bytes == welcome
        ));
    }

    /// `payload` is a NIP-44 v2 payload of a `plaintext_len`-byte plaintext
    /// with the 6-byte extended length prefix: version, nonce, prefix, padded
    /// plaintext and MAC.
    #[track_caller]
    fn assert_nip44_extended_length(payload: &str, plaintext_len: usize) {
        assert!(plaintext_len >= 65_536, "{plaintext_len}-byte plaintext");
        let decoded = BASE64_STANDARD.decode(payload).unwrap();
        assert_eq!(
            decoded.len(),
            1 + 32 + 6 + nip44_padded_len(plaintext_len) + 32
        );
    }

    /// NIP-44 v2 `calc_padded_len`.
    fn nip44_padded_len(len: usize) -> usize {
        if len <= 32 {
            return 32;
        }
        let next_power = 1usize << (usize::BITS - (len - 1).leading_zeros());
        let chunk = if next_power <= 256 {
            32
        } else {
            next_power / 8
        };
        chunk * ((len - 1) / chunk + 1)
    }

    #[tokio::test]
    async fn welcome_provenance_uses_computed_unsigned_rumor_id() {
        let sender = sender_keys();
        let receiver = receiver_keys();
        let peeler = sealer(&receiver);
        let base = EventBuilder::new(
            Kind::Custom(KIND_MARMOT_WELCOME_RUMOR),
            BASE64_STANDARD.encode(b"mls welcome bytes"),
        )
        .tags([
            Tag::custom(KEY_PACKAGE_EVENT_TAG, ["44".repeat(32)]),
            Tag::custom(WELCOME_RELAYS_TAG, ["wss://group-a.example"]),
        ])
        .finalize_unsigned(sender.public_key());
        let expected = base.compute_id().to_bytes();
        for claimed in [
            None,
            Some(nostr::prelude::EventId::from_byte_array([0x77; 32])),
        ] {
            let mut rumor = base.clone();
            rumor.id = claimed;
            let wrap = GiftWrapBuilder::new(receiver.public_key(), rumor)
                .finalize(&sender)
                .unwrap();
            let message = NostrTransportEvent::from_nostr_event(&wrap)
                .unwrap()
                .to_transport_message()
                .unwrap();
            let (peeled, provenance) = peeler.unseal_with_provenance(&message).await.unwrap();
            assert!(matches!(peeled.content, PeeledContent::Welcome { .. }));
            let provenance = provenance.expect("Welcome has authenticated provenance");
            assert_eq!(provenance.rumor_event_id, expected);
            assert_eq!(provenance.key_package_event_id, Some([0x44; 32]));
            assert_eq!(provenance.key_package_ref, None);
        }
    }

    #[tokio::test]
    async fn welcome_peel_with_wrong_private_key_fails_closed() {
        let sender = sender_keys();
        let receiver = receiver_keys();
        let wrong_receiver = wrong_receiver_keys();
        let recipient = MemberId::new(receiver.public_key().to_bytes().to_vec());
        let sender_peeler = sealer(&sender);
        let wrong_peeler = sealer(&wrong_receiver);
        let wrapped = sender_peeler
            .seal_welcome(&outbound(
                &recipient,
                b"mls welcome bytes".to_vec(),
                sample_welcome_metadata(),
            ))
            .await
            .expect("wrap succeeds");

        let err = wrong_peeler
            .unseal(&wrapped)
            .await
            .expect_err("wrong recipient key cannot decrypt");

        assert!(matches!(err, PeelerError::DecryptFailed));
    }

    #[tokio::test]
    async fn welcome_peel_rejects_mismatched_p_tag_and_envelope() {
        let sender = sender_keys();
        let receiver = receiver_keys();
        let recipient = MemberId::new(receiver.public_key().to_bytes().to_vec());
        let peeler = sealer(&sender);
        let mut wrapped = peeler
            .seal_welcome(&outbound(
                &recipient,
                b"mls welcome bytes".to_vec(),
                sample_welcome_metadata(),
            ))
            .await
            .expect("wrap succeeds");
        wrapped.envelope = TransportEnvelope::Welcome {
            recipient: MemberId::new(vec![0x55; 32]),
        };

        let err = sealer(&receiver)
            .unseal(&wrapped)
            .await
            .expect_err("mismatched route should not peel");

        assert!(matches!(err, PeelerError::WrongRecipient));
    }

    #[tokio::test]
    async fn welcome_peel_rejects_duplicate_recipient_tags() {
        // #336 — `ensure_welcome_routing_matches` runs before gift-wrap
        // signature verification, so a multi-`p` payload is rejected at the
        // routing boundary even when the envelope names a valid recipient.
        let sender = sender_keys();
        let receiver = receiver_keys();
        let recipient = MemberId::new(receiver.public_key().to_bytes().to_vec());
        let mut wrapped = sealer(&sender)
            .seal_welcome(&outbound(
                &recipient,
                b"mls welcome bytes".to_vec(),
                sample_welcome_metadata(),
            ))
            .await
            .expect("wrap succeeds");
        let mut event = NostrTransportEvent::from_transport_message(&wrapped).unwrap();
        event.tags.push(vec!["p".into(), "66".repeat(32)]);
        event.id = event.computed_id();
        wrapped.payload = serde_json::to_vec(&event).unwrap();

        let err = sealer(&receiver)
            .unseal(&wrapped)
            .await
            .expect_err("duplicate p tags should not peel");

        assert!(matches!(err, PeelerError::Malformed(_)));
    }

    #[tokio::test]
    async fn welcome_peel_rejects_unsigned_gift_wrap_after_route_mapping() {
        let receiver = receiver_keys();
        let mut event = NostrTransportEvent {
            id: String::new(),
            pubkey: "44".repeat(32),
            created_at: 1_700_000_001,
            kind: KIND_NIP59_GIFT_WRAP,
            tags: vec![vec!["p".into(), receiver.public_key().to_hex()]],
            content: "gift wrap body".into(),
            sig: None,
        };
        event.id = event.computed_id();
        let unsigned = event
            .to_transport_message()
            .expect("route mapping accepts unverified gift-wrap envelope");

        let err = sealer(&receiver)
            .unseal(&unsigned)
            .await
            .expect_err("peeling verifies the signed gift wrap");

        assert!(matches!(err, PeelerError::InvalidSignature));
    }

    #[tokio::test]
    async fn welcome_peel_rejects_authentic_non_welcome_rumor() {
        let sender = sender_keys();
        let receiver = receiver_keys();
        let rumor = EventBuilder::new(Kind::TextNote, "not a Marmot welcome")
            .finalize_unsigned(sender.public_key());
        let gift_wrap = GiftWrapBuilder::new(receiver.public_key(), rumor)
            .finalize(&sender)
            .unwrap();
        let wrapped = NostrTransportEvent::from_nostr_event(&gift_wrap)
            .unwrap()
            .to_transport_message()
            .unwrap();

        let peeler = sealer(&receiver);
        let err = peeler
            .unseal(&wrapped)
            .await
            .expect_err("wrong rumor kind should not peel");

        assert!(matches!(err, PeelerError::Malformed(_)));

        // Opened once as a gift wrap to the account, the rumor comes back
        // unread, authored by the seal's signer.
        let AccountGiftWrap::Other(unwrapped) = peeler
            .open_account_gift_wrap(&wrapped)
            .await
            .expect("an authentic gift wrap opens")
        else {
            panic!("a non-Welcome rumor is not a Welcome");
        };
        assert_eq!(unwrapped.rumor.kind, Kind::TextNote);
        assert_eq!(unwrapped.sender, sender.public_key());
    }

    #[tokio::test]
    async fn welcome_wrap_emits_required_key_package_and_relays_tags() {
        let sender = sender_keys();
        let receiver = receiver_keys();
        let recipient = MemberId::new(receiver.public_key().to_bytes().to_vec());
        let metadata = sample_welcome_metadata();
        let wrapped = sealer(&sender)
            .seal_welcome(&outbound(
                &recipient,
                b"mls welcome bytes".to_vec(),
                metadata.clone(),
            ))
            .await
            .expect("wrap succeeds");
        let gift_wrap = NostrTransportEvent::from_transport_message(&wrapped)
            .unwrap()
            .to_verified_nostr_event()
            .unwrap();
        let unwrapped = nostr::nips::nip59::extract_rumor(&receiver, &gift_wrap).expect("unwrap");
        assert_eq!(
            rumor_single_tag_value(&unwrapped.rumor, KEY_PACKAGE_EVENT_TAG).unwrap(),
            hex::encode(metadata.key_package_event_id.as_slice()).as_str()
        );
        assert_eq!(
            rumor_single_tag_values(&unwrapped.rumor, WELCOME_RELAYS_TAG).unwrap(),
            vec!["wss://group-a.example", "wss://group-b.example"]
        );
        assert!(rumor_single_tag_value(&unwrapped.rumor, "encoding").is_err());
        // Content is base64 of the welcome bytes.
        assert_eq!(
            BASE64_STANDARD
                .decode(unwrapped.rumor.content.as_bytes())
                .unwrap(),
            b"mls welcome bytes".to_vec()
        );
    }

    #[tokio::test]
    async fn welcome_peel_rejects_missing_key_package_or_relays_tags() {
        let sender = sender_keys();
        let receiver = receiver_keys();
        let receiver_peeler = sealer(&receiver);

        let missing_key_package =
            welcome_rumor_gift_wrap(&sender, &receiver, 0, &[&["wss://group-a.example"]]).await;
        assert!(matches!(
            receiver_peeler.unseal(&missing_key_package).await,
            Err(PeelerError::Malformed(_))
        ));

        let missing_relays = welcome_rumor_gift_wrap(&sender, &receiver, 1, &[]).await;
        assert!(matches!(
            receiver_peeler.unseal(&missing_relays).await,
            Err(PeelerError::Malformed(_))
        ));
    }

    #[tokio::test]
    async fn welcome_peel_rejects_duplicate_key_package_or_relays_tags() {
        // #350 — the rumor `e` and `relays` tags are strict single-tag, matching
        // the kind-445 `h` path; duplicates are rejected, not first-matched.
        let sender = sender_keys();
        let receiver = receiver_keys();
        let receiver_peeler = sealer(&receiver);

        let duplicate_key_package =
            welcome_rumor_gift_wrap(&sender, &receiver, 2, &[&["wss://group-a.example"]]).await;
        assert!(matches!(
            receiver_peeler.unseal(&duplicate_key_package).await,
            Err(PeelerError::Malformed(_))
        ));

        let duplicate_relays = welcome_rumor_gift_wrap(
            &sender,
            &receiver,
            1,
            &[&["wss://group-a.example"], &["wss://group-b.example"]],
        )
        .await;
        assert!(matches!(
            receiver_peeler.unseal(&duplicate_relays).await,
            Err(PeelerError::Malformed(_))
        ));
    }

    #[tokio::test]
    async fn welcome_peel_rejects_unvalidated_relay_values() {
        // #392 — the relay strings are attacker-controlled: bound the count,
        // bound each entry's length, and require well-formed ws/wss URLs.
        let sender = sender_keys();
        let receiver = receiver_keys();
        let receiver_peeler = sealer(&receiver);

        let too_many: Vec<String> = (0..MAX_WELCOME_RELAYS + 1)
            .map(|i| format!("wss://relay-{i}.example"))
            .collect();
        let oversized_entry = format!("wss://{}.example", "a".repeat(MAX_WELCOME_RELAY_URL_LEN));
        let cases: Vec<Vec<&str>> = vec![
            too_many.iter().map(String::as_str).collect(),
            vec![oversized_entry.as_str()],
            vec!["https://relay.example"],
            vec!["not a relay url"],
            vec![],
        ];

        for relays in cases {
            let relay_tag: Vec<&[&str]> = vec![&relays[..]];
            let msg = welcome_rumor_gift_wrap(&sender, &receiver, 1, &relay_tag).await;
            assert!(
                matches!(
                    receiver_peeler.unseal(&msg).await,
                    Err(PeelerError::Malformed(_))
                ),
                "relay list {:?}... (len {}) should be rejected",
                relays.first(),
                relays.len()
            );
        }
    }

    #[tokio::test]
    async fn welcome_wrap_rejects_relay_metadata_it_would_not_peel() {
        // Outbound parity for #392: the wrap path applies the same relay
        // validation, so a misconfigured local relay list fails closed.
        let sender = sender_keys();
        let receiver = receiver_keys();
        let recipient = MemberId::new(receiver.public_key().to_bytes().to_vec());
        let peeler = sealer(&sender);

        let too_many: Vec<TransportEndpoint> = (0..MAX_WELCOME_RELAYS + 1)
            .map(|i| TransportEndpoint(format!("wss://relay-{i}.example")))
            .collect();
        for relays in [
            vec![],
            vec![TransportEndpoint("https://relay.example".into())],
            too_many,
        ] {
            let metadata = WelcomeMetadata::published(MessageId::new(vec![0x44; 32]), relays);
            let err = peeler
                .seal_welcome(&outbound(
                    &recipient,
                    b"mls welcome bytes".to_vec(),
                    metadata,
                ))
                .await
                .expect_err("invalid relay metadata should not wrap");
            assert!(matches!(err, PeelerError::WrapFailed(_)));
        }
    }

    /// Build a kind-444 welcome rumor gift wrap with `key_package_tags` copies
    /// of the `e` tag and one `relays` tag per entry of `relays_tags`, used to
    /// exercise receiver-side metadata validation.
    async fn welcome_rumor_gift_wrap(
        sender: &Keys,
        receiver: &Keys,
        key_package_tags: usize,
        relays_tags: &[&[&str]],
    ) -> TransportMessage {
        let mut builder = EventBuilder::new(
            Kind::Custom(KIND_MARMOT_WELCOME_RUMOR),
            BASE64_STANDARD.encode(b"mls welcome bytes"),
        );
        let mut tags = Vec::new();
        for _ in 0..key_package_tags {
            tags.push(Tag::custom(
                KEY_PACKAGE_EVENT_TAG,
                [hex::encode(
                    sample_welcome_metadata().key_package_event_id.as_slice(),
                )],
            ));
        }
        for relays in relays_tags {
            tags.push(Tag::custom(WELCOME_RELAYS_TAG, relays.iter().copied()));
        }
        if !tags.is_empty() {
            builder = builder.tags(tags);
        }
        let rumor = builder.finalize_unsigned(sender.public_key());
        let gift_wrap = GiftWrapBuilder::new(receiver.public_key(), rumor)
            .finalize(sender)
            .unwrap();
        NostrTransportEvent::from_nostr_event(&gift_wrap)
            .unwrap()
            .to_transport_message()
            .unwrap()
    }

    fn sample_welcome_metadata() -> WelcomeMetadata {
        WelcomeMetadata::published(
            MessageId::new(vec![0x44; 32]),
            vec![
                TransportEndpoint("wss://group-a.example".into()),
                TransportEndpoint("wss://group-b.example".into()),
            ],
        )
    }

    fn sender_keys() -> Keys {
        Keys::parse("6b911fd37cdf5c81d4c0adb1ab7fa822ed253ab0ad9aa18d77257c88b29b718e").unwrap()
    }

    fn receiver_keys() -> Keys {
        Keys::parse("7b911fd37cdf5c81d4c0adb1ab7fa822ed253ab0ad9aa18d77257c88b29b718e").unwrap()
    }

    fn wrong_receiver_keys() -> Keys {
        Keys::parse("5b911fd37cdf5c81d4c0adb1ab7fa822ed253ab0ad9aa18d77257c88b29b718e").unwrap()
    }

    #[tokio::test]
    async fn welcome_peel_rejects_48_byte_key_package_event_id_on_e_tag() {
        let sender = sender_keys();
        let receiver = receiver_keys();
        let receiver_peeler = sealer(&receiver);

        let valid_msg =
            welcome_rumor_gift_wrap(&sender, &receiver, 1, &[&["wss://group-a.example"]]).await;
        assert!(receiver_peeler.unseal(&valid_msg).await.is_ok());

        let rumor = EventBuilder::new(
            Kind::Custom(KIND_MARMOT_WELCOME_RUMOR),
            BASE64_STANDARD.encode(b"mls welcome bytes"),
        )
        .tags([
            Tag::custom(KEY_PACKAGE_EVENT_TAG, ["44".repeat(48)]),
            Tag::custom(WELCOME_RELAYS_TAG, ["wss://group-a.example"]),
        ])
        .finalize_unsigned(sender.public_key());
        let gift_wrap = GiftWrapBuilder::new(receiver.public_key(), rumor)
            .finalize(&sender)
            .unwrap();
        let bad_msg = NostrTransportEvent::from_nostr_event(&gift_wrap)
            .unwrap()
            .to_transport_message()
            .unwrap();
        assert!(matches!(
            receiver_peeler.unseal(&bad_msg).await,
            Err(PeelerError::Malformed(_))
        ));
    }

    async fn welcome_rumor_with_ratchet_tree_tags(
        sender: &Keys,
        receiver: &Keys,
        ratchet_tree_tags: &[&[&str]],
    ) -> TransportMessage {
        let mut tags = vec![
            Tag::custom(
                KEY_PACKAGE_EVENT_TAG,
                [hex::encode(
                    sample_welcome_metadata().key_package_event_id.as_slice(),
                )],
            ),
            Tag::custom(WELCOME_RELAYS_TAG, ["wss://group-a.example"]),
        ];
        for fields in ratchet_tree_tags {
            tags.push(Tag::custom(RATCHET_TREE_TAG, fields.iter().copied()));
        }
        let rumor = EventBuilder::new(
            Kind::Custom(KIND_MARMOT_WELCOME_RUMOR),
            BASE64_STANDARD.encode(b"mls welcome bytes"),
        )
        .tags(tags)
        .finalize_unsigned(sender.public_key());
        let gift_wrap = GiftWrapBuilder::new(receiver.public_key(), rumor)
            .finalize(sender)
            .unwrap();
        NostrTransportEvent::from_nostr_event(&gift_wrap)
            .unwrap()
            .to_transport_message()
            .unwrap()
    }

    #[tokio::test]
    async fn welcome_peel_parses_valid_ratchet_tree_tag_and_skips_unknown_or_non_canonical_locators()
     {
        let sender = sender_keys();
        let receiver = receiver_keys();
        let receiver_peeler = sealer(&receiver);
        let hash_hex = "ab".repeat(32);
        let blossom = format!("blossom-v1 https://blossom.example/{hash_hex}");
        let non_canonical_blossom = format!("blossom-v1 https://cdn.example/{hash_hex}.bin");
        let unknown_kind = format!("ipfs-v1 ipfs://{hash_hex}");
        let max_len_locator = format!("other-v1 {}", "x".repeat(2176));

        let msg = welcome_rumor_with_ratchet_tree_tags(
            &sender,
            &receiver,
            &[&[
                "1",
                &hash_hex,
                "4294967295",
                "0",
                &blossom,
                &non_canonical_blossom,
                &unknown_kind,
                &max_len_locator,
            ]],
        )
        .await;
        let peeled = receiver_peeler
            .unseal(&msg)
            .await
            .expect("valid ratchet_tree tag with 4 distinct locators peels cleanly");
        let PeeledContent::Welcome {
            ratchet_tree_reference: Some(reference),
            ..
        } = peeled.content
        else {
            panic!("expected extracted ratchet_tree_reference");
        };
        assert_eq!(reference.version, 1);
        assert_eq!(reference.blob_sha256, [0xab; 32]);
        assert_eq!(reference.blob_size, u32::MAX);
        assert_eq!(reference.available_until, 0);
        assert_eq!(reference.locators.len(), 4);

        // u64::MAX available_until and blob_size == 64 also accepted.
        let min_size_max_ttl = format!("blossom-v1 https://b2.example/{hash_hex}");
        let msg = welcome_rumor_with_ratchet_tree_tags(
            &sender,
            &receiver,
            &[&[
                "1",
                &hash_hex,
                "64",
                "18446744073709551615",
                &min_size_max_ttl,
            ]],
        )
        .await;
        assert!(receiver_peeler.unseal(&msg).await.is_ok());
    }

    #[tokio::test]
    async fn welcome_peel_rejects_malformed_ratchet_tree_tags() {
        let sender = sender_keys();
        let receiver = receiver_keys();
        let receiver_peeler = sealer(&receiver);
        let hash_hex = "ab".repeat(32);
        let valid_loc = format!("blossom-v1 https://blossom.example/{hash_hex}");
        let valid_loc2 = format!("blossom-v1 https://b2.example/{hash_hex}");
        let valid_loc3 = format!("blossom-v1 https://b3.example/{hash_hex}");
        let valid_loc4 = format!("blossom-v1 https://b4.example/{hash_hex}");
        let valid_loc5 = format!("blossom-v1 https://b5.example/{hash_hex}");

        // Duplicate ratchet_tree tags
        let dup_tags = welcome_rumor_with_ratchet_tree_tags(
            &sender,
            &receiver,
            &[
                &["1", &hash_hex, "64", "1800000000", &valid_loc],
                &["1", &hash_hex, "64", "1800000000", &valid_loc2],
            ],
        )
        .await;
        assert!(matches!(
            receiver_peeler.unseal(&dup_tags).await,
            Err(PeelerError::Malformed(_))
        ));

        let bad_hex_upper = "AB".repeat(32);
        let bad_hex_short = "ab".repeat(31);
        let bad_double_space = format!("blossom-v1  https://blossom.example/{hash_hex}");
        let bad_trailing_space = format!("blossom-v1 https://blossom.example/{hash_hex} ");
        let bad_over_value = format!("blossom-v1 {}", "a".repeat(2177));
        let bad_cases: Vec<Vec<&str>> = vec![
            // Wrong versions
            vec!["2", &hash_hex, "64", "1800000000", &valid_loc],
            vec!["01", &hash_hex, "64", "1800000000", &valid_loc],
            // Bad hashes
            vec!["1", &bad_hex_upper, "64", "1800000000", &valid_loc],
            vec!["1", &bad_hex_short, "64", "1800000000", &valid_loc],
            // Bad blob_size
            vec!["1", &hash_hex, "63", "1800000000", &valid_loc],
            vec!["1", &hash_hex, "064", "1800000000", &valid_loc],
            vec!["1", &hash_hex, "+64", "1800000000", &valid_loc],
            vec!["1", &hash_hex, "4294967296", "1800000000", &valid_loc],
            vec!["1", &hash_hex, "0", "1800000000", &valid_loc],
            // Bad available_until
            vec!["1", &hash_hex, "64", "00", &valid_loc],
            vec!["1", &hash_hex, "64", "01", &valid_loc],
            vec!["1", &hash_hex, "64", "-1", &valid_loc],
            vec!["1", &hash_hex, "64", "18446744073709551616", &valid_loc],
            // Locator count bounds & uniqueness
            vec!["1", &hash_hex, "64", "1800000000"],
            vec![
                "1",
                &hash_hex,
                "64",
                "1800000000",
                &valid_loc,
                &valid_loc2,
                &valid_loc3,
                &valid_loc4,
                &valid_loc5,
            ],
            vec!["1", &hash_hex, "64", "1800000000", &valid_loc, &valid_loc],
            // Malformed locator strings & kinds
            vec!["1", &hash_hex, "64", "1800000000", "blossom-v1"],
            vec!["1", &hash_hex, "64", "1800000000", &bad_double_space],
            vec!["1", &hash_hex, "64", "1800000000", &bad_trailing_space],
            vec![
                "1",
                &hash_hex,
                "64",
                "1800000000",
                "Blossom https://b.example",
            ],
            vec![
                "1",
                &hash_hex,
                "64",
                "1800000000",
                "blossom_v1 https://b.example",
            ],
            vec!["1", &hash_hex, "64", "1800000000", &bad_over_value],
        ];
        for fields in bad_cases {
            let msg = welcome_rumor_with_ratchet_tree_tags(&sender, &receiver, &[&fields]).await;
            assert!(
                matches!(
                    receiver_peeler.unseal(&msg).await,
                    Err(PeelerError::Malformed(_))
                ),
                "malformed ratchet_tree tag should be rejected: {fields:?}"
            );
        }
    }

    #[tokio::test]
    async fn reinit_i_tag_welcome_round_trips_and_matches_sealed_len() {
        let sender = sender_keys();
        let receiver = receiver_keys();
        let recipient = MemberId::new(receiver.public_key().to_bytes().to_vec());
        let sender_peeler = sealer(&sender);
        let receiver_peeler = sealer(&receiver);

        for kp_ref in [vec![0x3a; 32], vec![0x7c; 48]] {
            let metadata = WelcomeMetadata::reinit_offer(
                kp_ref.clone(),
                vec![TransportEndpoint("wss://group-a.example".into())],
            );
            let welcome = outbound(&recipient, b"reinit welcome bytes".to_vec(), metadata);
            let wrapped = sender_peeler
                .seal_welcome(&welcome)
                .await
                .expect("reinit i-tag wrap succeeds");
            assert_eq!(wrapped.payload.len(), sealed_welcome_event_len(&welcome));

            let (peeled, provenance) = receiver_peeler
                .unseal_with_provenance(&wrapped)
                .await
                .expect("reinit i-tag unseal succeeds");
            assert_eq!(
                peeled.content,
                PeeledContent::Welcome {
                    created_at: Some(FIXED_CREATED_AT),
                    bytes: b"reinit welcome bytes".to_vec(),
                    key_package_event_id: None,
                    key_package_ref: Some(kp_ref.clone()),
                    ratchet_tree_reference: None,
                    pq_welcome: None,
                }
            );
            let provenance = provenance.expect("provenance present");
            assert_eq!(provenance.key_package_event_id, None);
            assert_eq!(provenance.key_package_ref, Some(kp_ref));
        }
    }

    #[tokio::test]
    async fn welcome_rejects_mutually_exclusive_and_malformed_i_tags() {
        let sender = sender_keys();
        let receiver = receiver_keys();
        let recipient = MemberId::new(receiver.public_key().to_bytes().to_vec());
        let sender_peeler = sealer(&sender);
        let receiver_peeler = sealer(&receiver);

        let wrap_tags = |tags: Vec<Tag>| {
            let rumor = EventBuilder::new(
                Kind::Custom(KIND_MARMOT_WELCOME_RUMOR),
                BASE64_STANDARD.encode(b"mls welcome bytes"),
            )
            .tags(tags)
            .finalize_unsigned(sender.public_key());
            let gift_wrap = GiftWrapBuilder::new(receiver.public_key(), rumor)
                .finalize(&sender)
                .unwrap();
            NostrTransportEvent::from_nostr_event(&gift_wrap)
                .unwrap()
                .to_transport_message()
                .unwrap()
        };

        let relay_tag = Tag::custom(WELCOME_RELAYS_TAG, ["wss://group-a.example"]);
        let valid_e = Tag::custom(KEY_PACKAGE_EVENT_TAG, ["44".repeat(32)]);
        let valid_i = Tag::custom(KEY_PACKAGE_REF_TAG, ["33".repeat(32)]);

        let bad_cases = vec![
            vec![valid_e, valid_i.clone(), relay_tag.clone()],
            vec![relay_tag.clone()],
            vec![valid_i.clone(), valid_i, relay_tag.clone()],
            vec![Tag::custom(KEY_PACKAGE_REF_TAG, [""]), relay_tag.clone()],
            vec![Tag::custom(KEY_PACKAGE_REF_TAG, ["abc"]), relay_tag.clone()],
            vec![
                Tag::custom(KEY_PACKAGE_REF_TAG, ["AA".repeat(32)]),
                relay_tag.clone(),
            ],
            vec![
                Tag::custom(KEY_PACKAGE_REF_TAG, ["zz".repeat(32)]),
                relay_tag.clone(),
            ],
            vec![
                Tag::custom(
                    KEY_PACKAGE_REF_TAG,
                    ["11".repeat(MAX_KEY_PACKAGE_REF_LEN + 1)],
                ),
                relay_tag,
            ],
        ];

        for tags in bad_cases {
            let msg = wrap_tags(tags);
            assert!(
                matches!(
                    receiver_peeler.unseal(&msg).await,
                    Err(PeelerError::Malformed(_))
                ),
                "malformed e/i tag combination must be rejected"
            );
        }

        let invalid_seal_metas = [
            WelcomeMetadata {
                key_package_event_id: MessageId::new(vec![0x44; 32]),
                key_package_ref: Some(vec![0x33; 32]),
                relays: vec![TransportEndpoint("wss://group-a.example".into())],
                ratchet_tree_reference: None,
                pq_wrap: None,
            },
            WelcomeMetadata {
                key_package_event_id: MessageId::new(Vec::new()),
                key_package_ref: None,
                relays: vec![TransportEndpoint("wss://group-a.example".into())],
                ratchet_tree_reference: None,
                pq_wrap: None,
            },
            WelcomeMetadata::reinit_offer(
                Vec::new(),
                vec![TransportEndpoint("wss://group-a.example".into())],
            ),
            WelcomeMetadata::reinit_offer(
                vec![0x11; MAX_KEY_PACKAGE_REF_LEN + 1],
                vec![TransportEndpoint("wss://group-a.example".into())],
            ),
        ];

        for meta in invalid_seal_metas {
            let w = outbound(&recipient, b"mls welcome bytes".to_vec(), meta);
            assert_eq!(sealed_welcome_event_len(&w), 0);
            assert!(matches!(
                sender_peeler.seal_welcome(&w).await,
                Err(PeelerError::WrapFailed(_))
            ));
        }
    }

    #[tokio::test]
    async fn seal_welcome_and_sealed_len_emit_ratchet_tree_tag() {
        let sender = sender_keys();
        let receiver = receiver_keys();
        let recipient = MemberId::new(receiver.public_key().to_bytes().to_vec());
        let sha = [0x42; 32];
        let reference = RatchetTreeReference {
            version: 1,
            blob_sha256: sha,
            blob_size: 256,
            available_until: 1_900_000_000,
            locators: vec![
                RatchetTreeLocator::canonical_blossom_v1("https://b1.example", &sha).unwrap(),
                RatchetTreeLocator::canonical_blossom_v1("https://b2.example", &sha).unwrap(),
            ],
        };
        let metadata = WelcomeMetadata {
            ratchet_tree_reference: Some(reference.clone()),
            ..sample_welcome_metadata()
        };
        let welcome = outbound(&recipient, b"external-tree-welcome".to_vec(), metadata);
        let sealed = sealer(&sender)
            .seal_welcome(&welcome)
            .await
            .expect("valid reference seals");
        assert_eq!(sealed.payload.len(), sealed_welcome_event_len(&welcome));
        let peeled = sealer(&receiver).unseal(&sealed).await.unwrap();
        assert_eq!(
            peeled.content,
            PeeledContent::Welcome {
                created_at: Some(FIXED_CREATED_AT),
                bytes: b"external-tree-welcome".to_vec(),
                key_package_event_id: Some(sample_welcome_metadata().key_package_event_id),
                key_package_ref: None,
                ratchet_tree_reference: Some(reference),
                pq_welcome: None,
            }
        );

        let mut bad_ref_meta = sample_welcome_metadata();
        bad_ref_meta.ratchet_tree_reference = Some(RatchetTreeReference {
            version: 9,
            blob_sha256: sha,
            blob_size: 256,
            available_until: 1_900_000_000,
            locators: vec![
                RatchetTreeLocator::canonical_blossom_v1("https://b1.example", &sha).unwrap(),
            ],
        });
        let err = sealer(&sender)
            .seal_welcome(&outbound(&recipient, b"welcome".to_vec(), bad_ref_meta))
            .await
            .expect_err("invalid ratchet_tree reference must not seal");
        assert!(matches!(err, PeelerError::WrapFailed(_)));
    }

    #[tokio::test]
    async fn welcome_seal_and_rewrap_with_pow_unseal_without_extra_signer_calls() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Debug)]
        struct CountingSigner {
            inner: Keys,
            sign_calls: Arc<AtomicUsize>,
            encrypt_calls: Arc<AtomicUsize>,
        }

        impl MarmotNostrSigner for CountingSigner {
            fn get_public_key(
                &self,
            ) -> crate::SignerFuture<'_, Result<PublicKey, crate::MarmotSignerError>> {
                Box::pin(async move { Ok(self.inner.public_key()) })
            }

            fn sign_event(
                &self,
                unsigned: UnsignedEvent,
            ) -> crate::SignerFuture<'_, Result<Event, crate::MarmotSignerError>> {
                self.sign_calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    use nostr::prelude::FinalizeEvent;
                    unsigned
                        .finalize(&self.inner)
                        .map_err(|e| crate::MarmotSignerError::new(e.to_string()))
                })
            }

            fn nip04_encrypt<'a>(
                &'a self,
                _public_key: &'a PublicKey,
                _content: &'a str,
            ) -> crate::SignerFuture<'a, Result<String, crate::MarmotSignerError>> {
                Box::pin(async move { Err(crate::MarmotSignerError::new("unused")) })
            }

            fn nip04_decrypt<'a>(
                &'a self,
                _public_key: &'a PublicKey,
                _payload: &'a str,
            ) -> crate::SignerFuture<'a, Result<String, crate::MarmotSignerError>> {
                Box::pin(async move { Err(crate::MarmotSignerError::new("unused")) })
            }

            fn nip44_encrypt<'a>(
                &'a self,
                recipient: &'a PublicKey,
                plaintext: &'a str,
            ) -> crate::SignerFuture<'a, Result<String, crate::MarmotSignerError>> {
                self.encrypt_calls.fetch_add(1, Ordering::SeqCst);
                let plaintext = plaintext.to_owned();
                Box::pin(async move {
                    nostr::nips::nip44::encrypt(
                        self.inner.secret_key(),
                        recipient,
                        plaintext,
                        nostr::nips::nip44::Version::default(),
                    )
                    .map_err(|e| crate::MarmotSignerError::new(e.to_string()))
                })
            }

            fn nip44_decrypt<'a>(
                &'a self,
                sender: &'a PublicKey,
                ciphertext: &'a str,
            ) -> crate::SignerFuture<'a, Result<String, crate::MarmotSignerError>> {
                let ciphertext = ciphertext.to_owned();
                Box::pin(async move {
                    nostr::nips::nip44::decrypt(self.inner.secret_key(), sender, ciphertext)
                        .map_err(|e| crate::MarmotSignerError::new(e.to_string()))
                })
            }
        }

        let sender = Keys::generate();
        let recipient = Keys::generate();
        let recipient_member = MemberId::new(recipient.public_key().to_bytes().to_vec());
        let sign_calls = Arc::new(AtomicUsize::new(0));
        let encrypt_calls = Arc::new(AtomicUsize::new(0));
        let sender_sealer = NostrInboxSealer::new(
            Arc::new(CountingSigner {
                inner: sender.clone(),
                sign_calls: Arc::clone(&sign_calls),
                encrypt_calls: Arc::clone(&encrypt_calls),
            }),
            Arc::new(FixedClock(Timestamp(1_700_000_000))),
        );
        let receiver_sealer = sealer(&recipient);
        let welcome = outbound(
            &recipient_member,
            b"mls pow welcome payload".to_vec(),
            WelcomeMetadata {
                key_package_event_id: MessageId::new(vec![0xAB; 32]),
                key_package_ref: None,
                relays: vec![TransportEndpoint("wss://group-a.example".into())],
                ratchet_tree_reference: None,
                pq_wrap: None,
            },
        );

        // 1. Direct seal with NIP-13 PoW meets target difficulty, stays within
        //    the PoW-aware preflight upper bound, and unseals cleanly.
        let direct = sender_sealer
            .seal_welcome_with_pow(&welcome, 10)
            .await
            .expect("seal with PoW 10");
        assert!(sender_sealer.message_pow_difficulty(&direct) >= 10);
        assert!(
            direct.payload.len() <= sender_sealer.sealed_welcome_len_with_pow(&welcome, 10),
            "sealed_welcome_len_with_pow must bound actual mined kind-1059 JSON length"
        );
        assert_eq!(
            sender_sealer.sealed_welcome_len_with_pow(&welcome, 0),
            sender_sealer.sealed_welcome_len(&welcome)
        );
        let direct_dto = NostrTransportEvent::from_transport_message(&direct).unwrap();
        assert!(
            direct_dto
                .tags
                .iter()
                .any(|tag| tag.first().map(String::as_str) == Some("nonce")
                    && tag.get(2).map(String::as_str) == Some("10"))
        );
        let peeled_direct = receiver_sealer.unseal(&direct).await.unwrap();
        assert!(matches!(
            peeled_direct.content,
            PeeledContent::Welcome { ref bytes, .. } if bytes == b"mls pow welcome payload"
        ));

        // 2. Seal at PoW 0 with persisted re-wrap material, then re-wrap at PoW 12
        //    on a brand-new sealer instance (simulating restart) with 0 extra signer calls.
        let (base, rewrap_material) = sender_sealer
            .seal_welcome_for_pow(&welcome, 0)
            .await
            .unwrap();
        let rewrap_material = rewrap_material.expect("Nostr sealer returns rewrap material");
        assert_eq!(sender_sealer.message_pow_difficulty(&base), 0);
        let signs_before_rewrap = sign_calls.load(Ordering::SeqCst);
        let encrypts_before_rewrap = encrypt_calls.load(Ordering::SeqCst);

        let restarted_sealer = NostrInboxSealer::new(
            Arc::new(CountingSigner {
                inner: sender.clone(),
                sign_calls: Arc::clone(&sign_calls),
                encrypt_calls: Arc::clone(&encrypt_calls),
            }),
            Arc::new(FixedClock(Timestamp(1_700_000_000))),
        );
        let rewrapped = restarted_sealer
            .rewrap_welcome_with_pow(&base, Some(&rewrap_material), 12)
            .await
            .expect("rewrap succeeds")
            .expect("rewrap material produces a fresh gift wrap");
        assert_ne!(rewrapped.id, base.id);
        assert!(restarted_sealer.message_pow_difficulty(&rewrapped) >= 12);
        assert_eq!(
            sign_calls.load(Ordering::SeqCst),
            signs_before_rewrap,
            "rewrap must not call account signer"
        );
        assert_eq!(
            encrypt_calls.load(Ordering::SeqCst),
            encrypts_before_rewrap,
            "rewrap must not re-encrypt seal with account signer"
        );
        let peeled_rewrapped = receiver_sealer.unseal(&rewrapped).await.unwrap();
        assert!(matches!(
            peeled_rewrapped.content,
            PeeledContent::Welcome { ref bytes, .. } if bytes == b"mls pow welcome payload"
        ));
        assert_eq!(
            restarted_sealer
                .rewrap_welcome_with_pow(&base, None, 12)
                .await
                .unwrap(),
            None
        );

        // 3. Difficulty above the safety cap fails closed.
        assert!(matches!(
            sender_sealer
                .seal_welcome_with_pow(&welcome, crate::MAX_GIFT_WRAP_POW_DIFFICULTY + 1)
                .await,
            Err(PeelerError::WrapFailed(_))
        ));
        assert!(matches!(
            restarted_sealer
                .rewrap_welcome_with_pow(
                    &base,
                    Some(&rewrap_material),
                    crate::MAX_GIFT_WRAP_POW_DIFFICULTY + 1
                )
                .await,
            Err(PeelerError::WrapFailed(_))
        ));
    }

    struct InMemoryWrapKeySource(Vec<cgka_traits::peeler::LocalWelcomeWrapKey>);

    impl cgka_traits::peeler::WelcomeWrapKeySource for InMemoryWrapKeySource {
        fn local_welcome_wrap_keys(
            &self,
        ) -> Result<Vec<cgka_traits::peeler::LocalWelcomeWrapKey>, PeelerError> {
            Ok(self.0.clone())
        }
    }

    fn test_wrap_keypair(
        seed: [u8; 32],
        key_package_ref: Vec<u8>,
        delivery_kind: u8,
    ) -> (
        cgka_traits::peeler::PqWelcomeWrapTarget,
        cgka_traits::peeler::LocalWelcomeWrapKey,
    ) {
        use hpke_rs::{Hpke, Mode};
        use hpke_rs_crypto::types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
        use hpke_rs_rust_crypto::HpkeRustCrypto;
        use zeroize::Zeroizing;

        let hpke = Hpke::<HpkeRustCrypto>::try_new(
            Mode::Base,
            KemAlgorithm::XWingDraft06,
            KdfAlgorithm::HkdfSha384,
            AeadAlgorithm::ChaCha20Poly1305,
        )
        .unwrap();
        let (sk, pk) = hpke.derive_key_pair(&seed).unwrap().into_keys();
        let wrap_pk = pk.as_slice().to_vec();
        (
            cgka_traits::peeler::PqWelcomeWrapTarget {
                kem_id: cgka_traits::app_components::NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519,
                wrap_pk: wrap_pk.clone(),
                key_package_ref: key_package_ref.clone(),
                delivery_kind,
            },
            cgka_traits::peeler::LocalWelcomeWrapKey {
                key_package_ref,
                kem_id: cgka_traits::app_components::NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519,
                wrap_pk,
                wrap_sk: Zeroizing::new(sk.as_slice().to_vec()),
                created_at: FIXED_CREATED_AT,
                not_after: None,
                delivery_kind,
            },
        )
    }

    #[tokio::test]
    async fn pq_welcome_442_round_trip_zero_signer_calls_ephemeral_seal_and_exact_sealed_len() {
        #[derive(Debug)]
        struct UnreachableSenderSigner;

        impl crate::MarmotNostrSigner for UnreachableSenderSigner {
            fn get_public_key(
                &self,
            ) -> crate::SignerFuture<'_, Result<PublicKey, crate::MarmotSignerError>> {
                Box::pin(async { Err(crate::MarmotSignerError::new("must not call signer")) })
            }

            fn sign_event(
                &self,
                _unsigned: UnsignedEvent,
            ) -> crate::SignerFuture<'_, Result<Event, crate::MarmotSignerError>> {
                Box::pin(async { Err(crate::MarmotSignerError::new("must not call signer")) })
            }

            fn nip04_encrypt<'a>(
                &'a self,
                _public_key: &'a PublicKey,
                _content: &'a str,
            ) -> crate::SignerFuture<'a, Result<String, crate::MarmotSignerError>> {
                Box::pin(async { Err(crate::MarmotSignerError::new("must not call signer")) })
            }

            fn nip04_decrypt<'a>(
                &'a self,
                _public_key: &'a PublicKey,
                _payload: &'a str,
            ) -> crate::SignerFuture<'a, Result<String, crate::MarmotSignerError>> {
                Box::pin(async { Err(crate::MarmotSignerError::new("must not call signer")) })
            }

            fn nip44_encrypt<'a>(
                &'a self,
                _recipient: &'a PublicKey,
                _plaintext: &'a str,
            ) -> crate::SignerFuture<'a, Result<String, crate::MarmotSignerError>> {
                Box::pin(async { Err(crate::MarmotSignerError::new("must not call signer")) })
            }

            fn nip44_decrypt<'a>(
                &'a self,
                _sender: &'a PublicKey,
                _ciphertext: &'a str,
            ) -> crate::SignerFuture<'a, Result<String, crate::MarmotSignerError>> {
                Box::pin(async { Err(crate::MarmotSignerError::new("must not call signer")) })
            }
        }

        let receiver = Keys::generate();
        let receiver_member = MemberId::new(receiver.public_key().to_bytes().to_vec());
        let (target_a, local_a) = test_wrap_keypair(
            [0x10; 32],
            vec![0xaa; 48],
            cgka_traits::peeler::PQ_WELCOME_DELIVERY_KIND_PUBLISHED,
        );
        let (_, unrelated_local) = test_wrap_keypair(
            [0x20; 32],
            vec![0xbb; 48],
            cgka_traits::peeler::PQ_WELCOME_DELIVERY_KIND_PUBLISHED,
        );

        let sender_sealer = NostrInboxSealer::new(
            Arc::new(UnreachableSenderSigner),
            Arc::new(FixedClock(FIXED_CREATED_AT)),
        );
        let receiver_sealer =
            sealer(&receiver).with_welcome_wrap_key_source(Arc::new(InMemoryWrapKeySource(vec![
                unrelated_local,
                local_a.clone(),
            ])));

        let sha = [0x42; 32];
        let reference = RatchetTreeReference {
            version: 1,
            blob_sha256: sha,
            blob_size: 256,
            available_until: 1_900_000_000,
            locators: vec![
                RatchetTreeLocator::canonical_blossom_v1("https://b1.example", &sha).unwrap(),
            ],
        };

        for rt_ref in [None, Some(reference)] {
            let metadata = WelcomeMetadata {
                key_package_event_id: MessageId::new(vec![0x44; 32]),
                key_package_ref: Some(local_a.key_package_ref.clone()),
                relays: vec![TransportEndpoint("wss://ignored-on-442.example".into())],
                ratchet_tree_reference: rt_ref.clone(),
                pq_wrap: Some(target_a.clone()),
            };
            let mls_bytes = b"pq-mls-welcome-payload".to_vec();
            let welcome = outbound(&receiver_member, mls_bytes.clone(), metadata);

            let (sealed, rewrap_material) = sender_sealer
                .seal_welcome_for_pow(&welcome, 0)
                .await
                .expect("442 seal must succeed with zero signer calls");
            assert_eq!(sealed.payload.len(), sealed_welcome_event_len(&welcome));

            // Inspect outer kind 1059, kind 13 seal (E2 != E1, tags == []), and kind 442 rumor.
            let gift_wrap = Event::from_json(&sealed.payload).unwrap();
            assert_eq!(gift_wrap.kind, Kind::GiftWrap);
            let seal_json = nostr::nips::nip44::decrypt(
                receiver.secret_key(),
                &gift_wrap.pubkey,
                &gift_wrap.content,
            )
            .unwrap();
            let seal = Event::from_json(&seal_json).unwrap();
            assert_eq!(seal.kind, Kind::Seal);
            assert!(seal.tags.is_empty());
            seal.verify().unwrap();
            assert_ne!(seal.pubkey, gift_wrap.pubkey);

            let rumor_json =
                nostr::nips::nip44::decrypt(receiver.secret_key(), &seal.pubkey, &seal.content)
                    .unwrap();
            let rumor_val: serde_json::Value = serde_json::from_str(&rumor_json).unwrap();
            assert!(
                rumor_val
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|id| id.len() == 64),
                "kind 442 rumor must carry its computed NIP-01 id"
            );
            assert!(rumor_val.get("sig").is_none());
            assert_eq!(
                rumor_val.get("kind").and_then(serde_json::Value::as_u64),
                Some(u64::from(KIND_MARMOT_PQ_WELCOME_RUMOR))
            );
            assert_eq!(
                rumor_val
                    .get("tags")
                    .and_then(serde_json::Value::as_array)
                    .map(Vec::len),
                Some(0)
            );
            assert_ne!(
                rumor_val
                    .get("created_at")
                    .and_then(serde_json::Value::as_u64),
                Some(FIXED_CREATED_AT.0)
            );

            let base_content_b64 = rumor_val
                .get("content")
                .and_then(serde_json::Value::as_str)
                .unwrap()
                .to_owned();
            let decoded_base = BASE64_STANDARD.decode(&base_content_b64).unwrap();

            let (peeled, provenance) = receiver_sealer
                .unseal_with_provenance(&sealed)
                .await
                .expect("442 unseals cleanly");
            assert_eq!(peeled.sender, None);
            assert_eq!(
                peeled.content,
                PeeledContent::Welcome {
                    created_at: None,
                    bytes: mls_bytes.clone(),
                    key_package_event_id: None,
                    key_package_ref: None,
                    ratchet_tree_reference: rt_ref.clone(),
                    pq_welcome: Some(PqWelcomeProvenance {
                        delivery_kind: cgka_traits::peeler::PQ_WELCOME_DELIVERY_KIND_PUBLISHED,
                        key_package_ref: local_a.key_package_ref.clone(),
                    }),
                }
            );
            let provenance = provenance.expect("provenance present");
            assert_eq!(provenance.key_package_event_id, None);
            assert_eq!(
                provenance.key_package_ref,
                Some(local_a.key_package_ref.clone())
            );

            // Rewrap with PoW also makes zero signer calls, rotates E1/E2/HPKE enc, and preserves payload.
            let rewrapped = sender_sealer
                .rewrap_welcome_with_pow(&sealed, rewrap_material.as_deref(), 8)
                .await
                .unwrap()
                .expect("rewrap produces fresh wrap");
            assert!(sender_sealer.message_pow_difficulty(&rewrapped) >= 8);
            assert!(
                rewrapped.payload.len() <= sender_sealer.sealed_welcome_len_with_pow(&welcome, 8)
            );
            let rewrapped_wrap = Event::from_json(&rewrapped.payload).unwrap();
            assert_ne!(rewrapped_wrap.pubkey, gift_wrap.pubkey);
            let rewrapped_seal_json = nostr::nips::nip44::decrypt(
                receiver.secret_key(),
                &rewrapped_wrap.pubkey,
                &rewrapped_wrap.content,
            )
            .unwrap();
            let rewrapped_seal = Event::from_json(&rewrapped_seal_json).unwrap();
            assert_ne!(rewrapped_seal.pubkey, seal.pubkey);
            assert_ne!(rewrapped_seal.pubkey, rewrapped_wrap.pubkey);
            let rewrapped_rumor_json = nostr::nips::nip44::decrypt(
                receiver.secret_key(),
                &rewrapped_seal.pubkey,
                &rewrapped_seal.content,
            )
            .unwrap();
            let rewrapped_rumor: serde_json::Value =
                serde_json::from_str(&rewrapped_rumor_json).unwrap();
            let decoded_rewrap = BASE64_STANDARD
                .decode(rewrapped_rumor["content"].as_str().unwrap())
                .unwrap();
            let enc_end =
                3 + cgka_traits::app_components::NOSTR_WELCOME_WRAP_KEY_MLKEM768_X25519_ENC_LEN;
            assert_ne!(decoded_rewrap[3..enc_end], decoded_base[3..enc_end]);
            let (rewrap_peeled, _) = receiver_sealer
                .unseal_with_provenance(&rewrapped)
                .await
                .expect("rewrapped 442 unseals cleanly");
            assert_eq!(rewrap_peeled.content, peeled.content);

            // Non-target device (empty wrap keys) returns NotAddressedToThisDevice.
            let no_key_sealer = sealer(&receiver);
            assert!(matches!(
                no_key_sealer.unseal(&sealed).await,
                Err(PeelerError::NotAddressedToThisDevice)
            ));
        }

        // Prepare a genuinely valid MarmotPqWelcomeV1 payload for `local_a` so each
        // malformed-shape case below passes base64 and PQ envelope framing and is
        // rejected at its intended NIP-59 guard.
        let valid_pq_bytes = crate::pq_welcome::seal_pq_welcome_v1(
            &receiver.public_key(),
            &target_a,
            b"pq-mls-welcome-shape-test",
            None,
        )
        .unwrap();
        let valid_b64 = BASE64_STANDARD.encode(&valid_pq_bytes);

        let control_e2 = Keys::generate();
        let control_rumor = EventBuilder::new(
            Kind::Custom(KIND_MARMOT_PQ_WELCOME_RUMOR),
            valid_b64.clone(),
        )
        .finalize_unsigned(control_e2.public_key());
        let control_wrap =
            crate::gift_wrap_rumor(Arc::new(control_e2), receiver.public_key(), control_rumor)
                .await
                .unwrap();
        let control_msg = NostrTransportEvent::from_nostr_event(&control_wrap)
            .unwrap()
            .to_transport_message()
            .unwrap();
        assert!(
            receiver_sealer.unseal(&control_msg).await.is_ok(),
            "control PQ welcome must open cleanly before testing shape rejections"
        );

        // Tagged kind 442 rumor must be rejected as Malformed by rumor-tags guard.
        let e2 = Keys::generate();
        let tagged_rumor = EventBuilder::new(
            Kind::Custom(KIND_MARMOT_PQ_WELCOME_RUMOR),
            valid_b64.clone(),
        )
        .tag(Tag::custom(KEY_PACKAGE_REF_TAG, [hex::encode([0xaa; 48])]))
        .finalize_unsigned(e2.public_key());
        let wrapped_bad = crate::gift_wrap_rumor(Arc::new(e2), receiver.public_key(), tagged_rumor)
            .await
            .unwrap();
        let bad_msg = NostrTransportEvent::from_nostr_event(&wrapped_bad)
            .unwrap()
            .to_transport_message()
            .unwrap();
        assert!(matches!(
            receiver_sealer.unseal(&bad_msg).await,
            Err(PeelerError::Malformed(ref msg)) if msg.contains("empty tags")
        ));

        // Kind 13 seal carrying any tag must be rejected as Malformed by seal-tags guard.
        let seal_tag_e2 = Keys::generate();
        let clean_rumor = EventBuilder::new(
            Kind::Custom(KIND_MARMOT_PQ_WELCOME_RUMOR),
            valid_b64.clone(),
        )
        .finalize_unsigned(seal_tag_e2.public_key());
        let seal_ct = nostr::nips::nip44::encrypt(
            seal_tag_e2.secret_key(),
            &receiver.public_key(),
            clean_rumor.as_json(),
            nostr::nips::nip44::Version::default(),
        )
        .unwrap();
        let tagged_seal = EventBuilder::new(Kind::Seal, seal_ct)
            .tag(Tag::public_key(receiver.public_key()))
            .finalize(&seal_tag_e2)
            .unwrap();
        let wrapped_tagged_seal =
            crate::nip59::wrap_seal_with_pow(tagged_seal, receiver.public_key(), 0)
                .await
                .unwrap();
        let tagged_seal_msg = NostrTransportEvent::from_nostr_event(&wrapped_tagged_seal)
            .unwrap()
            .to_transport_message()
            .unwrap();
        assert!(matches!(
            receiver_sealer.unseal(&tagged_seal_msg).await,
            Err(PeelerError::Malformed(ref msg)) if msg.contains("kind 13 seal")
        ));

        // Signed rumor (rumor JSON carrying a `sig` field) must be rejected as Malformed by sig guard.
        let signed_rumor_e2 = Keys::generate();
        let signed_rumor = EventBuilder::new(Kind::Custom(KIND_MARMOT_PQ_WELCOME_RUMOR), valid_b64)
            .finalize(&signed_rumor_e2)
            .unwrap();
        let wrapped_signed_rumor = crate::nip59::wrap_seal_with_pow(
            EventBuilder::new(
                Kind::Seal,
                nostr::nips::nip44::encrypt(
                    signed_rumor_e2.secret_key(),
                    &receiver.public_key(),
                    signed_rumor.as_json(),
                    nostr::nips::nip44::Version::default(),
                )
                .unwrap(),
            )
            .finalize(&signed_rumor_e2)
            .unwrap(),
            receiver.public_key(),
            0,
        )
        .await
        .unwrap();
        let signed_rumor_msg = NostrTransportEvent::from_nostr_event(&wrapped_signed_rumor)
            .unwrap()
            .to_transport_message()
            .unwrap();
        assert!(matches!(
            receiver_sealer.unseal(&signed_rumor_msg).await,
            Err(PeelerError::Malformed(ref msg)) if msg.contains("sig")
        ));

        // Truncated 2-byte kind 442 envelope must fail header validation BEFORE querying wrap_key_source,
        // while a validly framed kind 442 envelope preserves transient Storage errors from the source.
        struct BusyCountingWrapKeySource(Arc<std::sync::atomic::AtomicUsize>);
        impl cgka_traits::peeler::WelcomeWrapKeySource for BusyCountingWrapKeySource {
            fn local_welcome_wrap_keys(
                &self,
            ) -> Result<Vec<cgka_traits::peeler::LocalWelcomeWrapKey>, PeelerError> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Err(PeelerError::Storage(cgka_traits::StorageError::Busy(
                    "busy".into(),
                )))
            }
        }
        let wrap_source_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let busy_sealer = sealer(&receiver).with_welcome_wrap_key_source(Arc::new(
            BusyCountingWrapKeySource(Arc::clone(&wrap_source_calls)),
        ));
        let trunc_e2 = Keys::generate();
        let trunc_rumor = EventBuilder::new(
            Kind::Custom(KIND_MARMOT_PQ_WELCOME_RUMOR),
            BASE64_STANDARD.encode([0x01_u8, 0x64]),
        )
        .finalize_unsigned(trunc_e2.public_key());
        let trunc_wrap =
            crate::gift_wrap_rumor(Arc::new(trunc_e2), receiver.public_key(), trunc_rumor)
                .await
                .unwrap();
        let trunc_msg = NostrTransportEvent::from_nostr_event(&trunc_wrap)
            .unwrap()
            .to_transport_message()
            .unwrap();
        assert!(matches!(
            busy_sealer.unseal(&trunc_msg).await,
            Err(PeelerError::Malformed(_))
        ));
        assert_eq!(
            wrap_source_calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "malformed PQ header must reject before loading wrap keys"
        );
        assert!(matches!(
            busy_sealer.unseal(&control_msg).await,
            Err(PeelerError::Storage(cgka_traits::StorageError::Busy(_)))
        ));
        assert_eq!(
            wrap_source_calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "validly framed PQ envelope queries wrap keys and preserves transient storage errors"
        );
    }

    #[tokio::test]
    async fn strict_pq_only_policy_rejects_kind_444_but_preserves_442_recovery_and_pairing() {
        let sender = Keys::generate();
        let receiver = Keys::generate();
        let receiver_member = MemberId::new(receiver.public_key().to_bytes().to_vec());
        let (target, local) = test_wrap_keypair(
            [0x55; 32],
            vec![0xcc; 48],
            cgka_traits::peeler::PQ_WELCOME_DELIVERY_KIND_PUBLISHED,
        );
        let sender_sealer = sealer(&sender);
        let strict_receiver = sealer(&receiver)
            .with_welcome_wrap_key_source(Arc::new(InMemoryWrapKeySource(vec![local])))
            .with_welcome_receive_policy(WelcomeReceivePolicy::StrictPqOnly);

        // Legacy kind 444 is rejected with LegacyWelcomeRejected.
        let legacy_msg = sender_sealer
            .seal_welcome(&outbound(
                &receiver_member,
                b"legacy-mls-welcome".to_vec(),
                sample_welcome_metadata(),
            ))
            .await
            .unwrap();
        assert!(matches!(
            strict_receiver.unseal(&legacy_msg).await,
            Err(PeelerError::LegacyWelcomeRejected)
        ));

        // PQ kind 442 is accepted cleanly.
        let pq_msg = sender_sealer
            .seal_welcome(&outbound(
                &receiver_member,
                b"pq-mls-welcome".to_vec(),
                WelcomeMetadata {
                    pq_wrap: Some(target),
                    ..sample_welcome_metadata()
                },
            ))
            .await
            .unwrap();
        assert!(strict_receiver.unseal(&pq_msg).await.is_ok());

        // Group recovery (1159) and device pairing (452) are NOT rejected by StrictPqOnly.
        let recovery_msg = sender_sealer
            .seal_group_recovery(
                &GroupRecoveryMessage {
                    group_id: cgka_traits::GroupId::new(vec![0x11; 16]),
                    request_id: [0x08; 32],
                    expires_at: 2_000_000_000,
                    body: cgka_traits::group_recovery::GroupRecoveryBody::Request {
                        device_key_hash: [0x09; 32],
                    },
                },
                &receiver_member,
            )
            .await
            .unwrap();
        assert!(matches!(
            strict_receiver.open_account_gift_wrap(&recovery_msg).await,
            Ok(AccountGiftWrap::GroupRecovery(_))
        ));

        let pairing_rumor = EventBuilder::new(Kind::Custom(452), "pairing-payload")
            .finalize_unsigned(sender.public_key());
        let pairing_wrap = crate::gift_wrap_rumor(
            Arc::new(sender.clone()),
            receiver.public_key(),
            pairing_rumor,
        )
        .await
        .unwrap();
        let pairing_msg = NostrTransportEvent::from_nostr_event(&pairing_wrap)
            .unwrap()
            .to_transport_message()
            .unwrap();
        assert!(matches!(
            strict_receiver.open_account_gift_wrap(&pairing_msg).await,
            Ok(AccountGiftWrap::Other(_))
        ));
    }

    #[tokio::test]
    async fn pq_welcome_442_reinit_delivery_kind_2_cross_binding_fallback_and_strict_policy() {
        #[derive(Debug)]
        struct UnreachableSenderSigner;

        impl crate::MarmotNostrSigner for UnreachableSenderSigner {
            fn get_public_key(
                &self,
            ) -> crate::SignerFuture<'_, Result<PublicKey, crate::MarmotSignerError>> {
                Box::pin(async { Err(crate::MarmotSignerError::new("must not call signer")) })
            }

            fn sign_event(
                &self,
                _unsigned: UnsignedEvent,
            ) -> crate::SignerFuture<'_, Result<Event, crate::MarmotSignerError>> {
                Box::pin(async { Err(crate::MarmotSignerError::new("must not call signer")) })
            }

            fn nip04_encrypt<'a>(
                &'a self,
                _public_key: &'a PublicKey,
                _content: &'a str,
            ) -> crate::SignerFuture<'a, Result<String, crate::MarmotSignerError>> {
                Box::pin(async { Err(crate::MarmotSignerError::new("must not call signer")) })
            }

            fn nip04_decrypt<'a>(
                &'a self,
                _public_key: &'a PublicKey,
                _payload: &'a str,
            ) -> crate::SignerFuture<'a, Result<String, crate::MarmotSignerError>> {
                Box::pin(async { Err(crate::MarmotSignerError::new("must not call signer")) })
            }

            fn nip44_encrypt<'a>(
                &'a self,
                _recipient: &'a PublicKey,
                _plaintext: &'a str,
            ) -> crate::SignerFuture<'a, Result<String, crate::MarmotSignerError>> {
                Box::pin(async { Err(crate::MarmotSignerError::new("must not call signer")) })
            }

            fn nip44_decrypt<'a>(
                &'a self,
                _sender: &'a PublicKey,
                _ciphertext: &'a str,
            ) -> crate::SignerFuture<'a, Result<String, crate::MarmotSignerError>> {
                Box::pin(async { Err(crate::MarmotSignerError::new("must not call signer")) })
            }
        }

        let sender = Keys::generate();
        let receiver = Keys::generate();
        let receiver_member = MemberId::new(receiver.public_key().to_bytes().to_vec());
        let kp_ref = vec![0xd2; 48];
        let (target_reinit, local_reinit) = test_wrap_keypair(
            [0x31; 32],
            kp_ref.clone(),
            cgka_traits::peeler::PQ_WELCOME_DELIVERY_KIND_REINIT,
        );
        let (target_published_same_key, local_published_same_key) = test_wrap_keypair(
            [0x31; 32],
            kp_ref.clone(),
            cgka_traits::peeler::PQ_WELCOME_DELIVERY_KIND_PUBLISHED,
        );

        let pq_sender_sealer = NostrInboxSealer::new(
            Arc::new(UnreachableSenderSigner),
            Arc::new(FixedClock(FIXED_CREATED_AT)),
        );
        let legacy_sender_sealer = sealer(&sender);
        let reinit_receiver =
            sealer(&receiver).with_welcome_wrap_key_source(Arc::new(InMemoryWrapKeySource(vec![
                local_reinit.clone(),
            ])));
        let strict_reinit_receiver = sealer(&receiver)
            .with_welcome_wrap_key_source(Arc::new(InMemoryWrapKeySource(vec![
                local_reinit.clone(),
            ])))
            .with_welcome_receive_policy(WelcomeReceivePolicy::StrictPqOnly);
        let wrong_kind_1_receiver =
            sealer(&receiver).with_welcome_wrap_key_source(Arc::new(InMemoryWrapKeySource(vec![
                local_published_same_key,
            ])));

        let sha = [0x99; 32];
        let reference = RatchetTreeReference {
            version: 1,
            blob_sha256: sha,
            blob_size: 512,
            available_until: 1_900_000_000,
            locators: vec![
                RatchetTreeLocator::canonical_blossom_v1("https://b1.example", &sha).unwrap(),
            ],
        };

        for rt_ref in [None, Some(reference.clone())] {
            let mut metadata = WelcomeMetadata::reinit_offer(
                kp_ref.clone(),
                vec![TransportEndpoint("wss://relay.example".into())],
            );
            metadata.ratchet_tree_reference = rt_ref.clone();
            metadata.pq_wrap = Some(target_reinit.clone());
            let welcome = outbound(&receiver_member, b"reinit-pq-welcome".to_vec(), metadata);

            let (sealed, rewrap_material) = pq_sender_sealer
                .seal_welcome_for_pow(&welcome, 0)
                .await
                .expect("ReInit 442 seal must succeed with zero signer calls");
            assert_eq!(sealed.payload.len(), sealed_welcome_event_len(&welcome));

            let (peeled, prov) = reinit_receiver
                .unseal_with_provenance(&sealed)
                .await
                .expect("delivery_kind=2 ReInit 442 must unseal");
            assert_eq!(peeled.sender, None);
            assert_eq!(
                peeled.content,
                PeeledContent::Welcome {
                    created_at: None,
                    bytes: b"reinit-pq-welcome".to_vec(),
                    key_package_event_id: None,
                    key_package_ref: None,
                    ratchet_tree_reference: rt_ref.clone(),
                    pq_welcome: Some(PqWelcomeProvenance {
                        delivery_kind: cgka_traits::peeler::PQ_WELCOME_DELIVERY_KIND_REINIT,
                        key_package_ref: kp_ref.clone(),
                    }),
                }
            );
            let prov = prov.expect("provenance");
            assert_eq!(prov.key_package_event_id, None);
            assert_eq!(prov.key_package_ref, Some(kp_ref.clone()));

            // StrictPqOnly accepts delivery_kind=2 kind 442 ReInit Welcomes.
            assert!(strict_reinit_receiver.unseal(&sealed).await.is_ok());

            // PoW rewrap also makes zero signer calls and preserves delivery_kind=2.
            let rewrapped = pq_sender_sealer
                .rewrap_welcome_with_pow(&sealed, rewrap_material.as_deref(), 8)
                .await
                .unwrap()
                .expect("rewrap produces fresh wrap");
            assert!(pq_sender_sealer.message_pow_difficulty(&rewrapped) >= 8);
            assert_eq!(
                reinit_receiver.unseal(&rewrapped).await.unwrap().content,
                peeled.content
            );

            // Cross-delivery_kind binding: local key with delivery_kind=1 must reject delivery_kind=2.
            assert!(matches!(
                wrong_kind_1_receiver.unseal(&sealed).await,
                Err(PeelerError::NotAddressedToThisDevice)
            ));
        }

        // Cross-delivery_kind reverse check: delivery_kind=1 envelope fails against delivery_kind=2 local key.
        let mut published_meta = WelcomeMetadata::published(
            MessageId::new([0x55; 32]),
            vec![TransportEndpoint("wss://relay.example".into())],
        );
        published_meta.pq_wrap = Some(target_published_same_key);
        let published_pq = pq_sender_sealer
            .seal_welcome(&outbound(
                &receiver_member,
                b"published-pq-welcome".to_vec(),
                published_meta,
            ))
            .await
            .unwrap();
        assert!(matches!(
            reinit_receiver.unseal(&published_pq).await,
            Err(PeelerError::NotAddressedToThisDevice)
        ));

        // Legacy fallback: ReInit Welcome with pq_wrap=None emits i-tagged kind 444, unseals under
        // Transitional, and is rejected under StrictPqOnly.
        let mut legacy_reinit_meta = WelcomeMetadata::reinit_offer(
            kp_ref.clone(),
            vec![TransportEndpoint("wss://relay.example".into())],
        );
        legacy_reinit_meta.ratchet_tree_reference = Some(reference.clone());
        let legacy_reinit_msg = legacy_sender_sealer
            .seal_welcome(&outbound(
                &receiver_member,
                b"legacy-reinit-444".to_vec(),
                legacy_reinit_meta,
            ))
            .await
            .unwrap();
        let (legacy_peeled, legacy_prov) = reinit_receiver
            .unseal_with_provenance(&legacy_reinit_msg)
            .await
            .unwrap();
        assert_eq!(
            legacy_peeled.content,
            PeeledContent::Welcome {
                created_at: Some(FIXED_CREATED_AT),
                bytes: b"legacy-reinit-444".to_vec(),
                key_package_event_id: None,
                key_package_ref: Some(kp_ref.clone()),
                ratchet_tree_reference: Some(reference),
                pq_welcome: None,
            }
        );
        assert_eq!(legacy_prov.unwrap().key_package_ref, Some(kp_ref));
        assert!(matches!(
            strict_reinit_receiver.unseal(&legacy_reinit_msg).await,
            Err(PeelerError::LegacyWelcomeRejected)
        ));
    }

    #[tokio::test]
    async fn pq_welcome_rewrap_material_uses_binary_encoding_and_decodes_legacy_json() {
        let sender_keys = Keys::generate();
        let receiver_keys = Keys::generate();
        let receiver_member = MemberId::new(receiver_keys.public_key().to_bytes().to_vec());
        let kp_ref = vec![0x42; 48];
        let (wrap_target, local_wrap_key) = test_wrap_keypair(
            [0x42; 32],
            kp_ref.clone(),
            cgka_traits::peeler::PQ_WELCOME_DELIVERY_KIND_PUBLISHED,
        );
        let sha = [0x99; 32];
        let reference = RatchetTreeReference {
            version: 1,
            blob_sha256: sha,
            blob_size: 4096,
            available_until: 1_900_000_000,
            locators: vec![
                RatchetTreeLocator::canonical_blossom_v1("https://blossom.example", &sha).unwrap(),
            ],
        };

        let sender_sealer = sealer(&sender_keys);
        let receiver_sealer = sealer(&receiver_keys)
            .with_welcome_wrap_key_source(Arc::new(InMemoryWrapKeySource(vec![local_wrap_key])));

        // Representative ~350 KB PQ MLS Welcome bytes.
        let mls_welcome: Vec<u8> = (0..350_000).map(|i| ((i * 29) & 0xff) as u8).collect();
        let mut meta = WelcomeMetadata::published(
            MessageId::new([0x33; 32]),
            vec![TransportEndpoint("wss://relay.example".into())],
        );
        meta.pq_wrap = Some(wrap_target.clone());
        meta.ratchet_tree_reference = Some(reference.clone());

        let (sealed, rewrap_material) = sender_sealer
            .seal_welcome_for_pow(&outbound(&receiver_member, mls_welcome.clone(), meta), 0)
            .await
            .unwrap();
        let binary_rewrap = rewrap_material.expect("PQ welcome must return rewrap_material");
        assert!(binary_rewrap.starts_with(b"MDKPQRW\0\x01"));

        let legacy_json_rewrap = serde_json::to_vec(&PqWelcomeRewrapMaterial {
            pq_welcome_rewrap_v1: 1,
            target: wrap_target,
            mls_welcome: mls_welcome.clone(),
            ratchet_tree_reference: Some(reference.clone()),
        })
        .unwrap();
        assert!(
            legacy_json_rewrap.len() >= binary_rewrap.len() * 3 + binary_rewrap.len() / 2,
            "expected >=3.5x reduction on PQ rewrap_material: json={} bin={}",
            legacy_json_rewrap.len(),
            binary_rewrap.len()
        );

        // Both binary and legacy JSON rewrap_material produce valid PoW rewraps.
        for (label, material) in [
            ("binary", binary_rewrap.as_slice()),
            ("legacy-json", legacy_json_rewrap.as_slice()),
        ] {
            let rewrapped = sender_sealer
                .rewrap_welcome_with_pow(&sealed, Some(material), 4)
                .await
                .unwrap_or_else(|e| panic!("{label} rewrap failed: {e:?}"))
                .expect("rewrap must emit a message");
            assert!(sender_sealer.message_pow_difficulty(&rewrapped) >= 4);
            let peeled = receiver_sealer.unseal(&rewrapped).await.unwrap();
            assert_eq!(
                peeled.content,
                PeeledContent::Welcome {
                    created_at: None,
                    bytes: mls_welcome.clone(),
                    key_package_event_id: None,
                    key_package_ref: None,
                    ratchet_tree_reference: Some(reference.clone()),
                    pq_welcome: Some(PqWelcomeProvenance {
                        delivery_kind: cgka_traits::peeler::PQ_WELCOME_DELIVERY_KIND_PUBLISHED,
                        key_package_ref: kp_ref.clone(),
                    }),
                }
            );
        }

        // Corrupt/unknown-version MDKPQRW bytes fail closed (never fall back to JSON or kind-13).
        let mut bad_ver = binary_rewrap.clone();
        bad_ver[7..9].copy_from_slice(&2_u16.to_be_bytes());
        assert!(matches!(
            sender_sealer
                .rewrap_welcome_with_pow(&sealed, Some(&bad_ver), 4)
                .await,
            Err(PeelerError::WrapFailed(msg)) if msg == "unsupported PQ welcome rewrap version 2"
        ));
        let mut trailing = binary_rewrap.clone();
        trailing.push(0);
        assert!(matches!(
            sender_sealer
                .rewrap_welcome_with_pow(&sealed, Some(&trailing), 4)
                .await,
            Err(PeelerError::WrapFailed(msg)) if msg == "trailing bytes in PQ welcome rewrap material"
        ));
        assert!(matches!(
            sender_sealer
                .rewrap_welcome_with_pow(&sealed, Some(&binary_rewrap[..12]), 4)
                .await,
            Err(PeelerError::WrapFailed(msg)) if msg.contains("truncated")
        ));
        let mut huge = b"MDKPQRW\0\x01\x00\x01".to_vec();
        cgka_traits::app_components::encode_quic_varint(
            (MAX_PQ_REWRAP_FIELD_LEN as u64) + 1,
            &mut huge,
        )
        .unwrap();
        assert!(matches!(
            sender_sealer
                .rewrap_welcome_with_pow(&sealed, Some(&huge), 4)
                .await,
            Err(PeelerError::WrapFailed(msg)) if msg == "PQ welcome rewrap wrap_pk exceeds format limit"
        ));
    }

    #[test]
    fn golden_hex_bytes_pin_mdkpqrw_v1_layout() {
        let sha = [0x99; 32];
        let material = PqWelcomeRewrapMaterial {
            pq_welcome_rewrap_v1: 1,
            target: cgka_traits::peeler::PqWelcomeWrapTarget {
                kem_id: 2,
                wrap_pk: vec![0x11, 0x22, 0x33],
                key_package_ref: vec![0x44, 0x55],
                delivery_kind: cgka_traits::peeler::PQ_WELCOME_DELIVERY_KIND_PUBLISHED,
            },
            mls_welcome: vec![0xde, 0xad, 0xbe, 0xef],
            ratchet_tree_reference: Some(RatchetTreeReference {
                version: 1,
                blob_sha256: sha,
                blob_size: 4096,
                available_until: 1_900_000_000,
                locators: vec![
                    RatchetTreeLocator::canonical_blossom_v1("https://b.example", &sha).unwrap(),
                ],
            }),
        };
        let expected_hex = "4d444b5051525700010002031122330244550104deadbeef010199999999999999999999999999999999999999999999999999999999999999990000100000000000713fb300405f0a626c6f73736f6d2d7631405268747470733a2f2f622e6578616d706c652f39393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939393939";
        let encoded = material.encode_binary().unwrap();
        assert_eq!(hex::encode(&encoded), expected_hex);
        let decoded =
            PqWelcomeRewrapMaterial::decode_binary(&hex::decode(expected_hex).unwrap()).unwrap();
        assert_eq!(decoded.pq_welcome_rewrap_v1, material.pq_welcome_rewrap_v1);
        assert_eq!(decoded.target, material.target);
        assert_eq!(decoded.mls_welcome, material.mls_welcome);
        assert_eq!(
            decoded.ratchet_tree_reference,
            material.ratchet_tree_reference
        );
    }
}
