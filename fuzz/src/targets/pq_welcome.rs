//! Seam 9 fuzz target: post-quantum Welcome delivery.
//!
//! A `kind 442` rumor carries a `MarmotPqWelcomeV1` envelope HPKE-sealed
//! (`MLKEM768-X25519`) to the `0x8014` welcome-wrap key a recipient published
//! in its KeyPackage. Anyone who reads that KeyPackage can seal any plaintext
//! to the key, so the receiver's whole open path is attacker-reachable:
//! NIP-59 unwrap, the empty-tags rule, envelope framing, trial decapsulation
//! over the retained wrap keys, then the padded payload and its optional
//! ratchet-tree reference. Modes:
//!
//! - 0: raw `0x8014` bytes through `decode_nostr_welcome_wrap_key_v1`.
//! - 1: a well-framed `0x8014` value whose public key is a valid key XOR the
//!   input, so mutations reach the ML-KEM modulus and X25519 low-order checks.
//! - 2: a `kind 442` rumor with input-derived content and tags.
//! - 3: a plaintext built from the input, HPKE-sealed by the harness to one of
//!   the receiver's wrap keys (or a key it never held), so mutations reach the
//!   payload decoder behind decryption.
//! - 4: production `seal_welcome` round trip with input-derived Welcome bytes
//!   and ratchet-tree reference.

use std::cell::RefCell;
use std::sync::{Arc, OnceLock};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use cgka_traits::app_components::{
    NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519, NOSTR_WELCOME_WRAP_KEY_MLKEM768_X25519_PK_LEN,
    NostrWelcomeWrapKeyV1, decode_nostr_welcome_wrap_key_v1, encode_nostr_welcome_wrap_key_v1,
    validate_mlkem768_x25519_public_key,
};
use cgka_traits::engine::{OutboundWelcome, WelcomeMetadata};
use cgka_traits::error::PeelerError;
use cgka_traits::ingest::PeeledContent;
use cgka_traits::peeler::{
    InboxSealer, LocalWelcomeWrapKey, PQ_WELCOME_DELIVERY_KIND_PUBLISHED,
    PQ_WELCOME_DELIVERY_KIND_REINIT, PqWelcomeWrapTarget, WelcomeWrapKeySource,
};
use cgka_traits::ratchet_tree_reference::{
    RatchetTreeLocator, RatchetTreeReference, marmot_padded_len,
};
use cgka_traits::transport::{EncryptedPayload, Timestamp, TransportMessage};
use cgka_traits::types::{MemberId, MessageId};
use cgka_traits::{TransportEndpoint, WallClock};
use hpke_rs::{Hpke, HpkePublicKey, Mode};
use hpke_rs_crypto::types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs_rust_crypto::HpkeRustCrypto;
use nostr::prelude::{
    EventBuilder, FinalizeUnsignedEvent, Keys, Kind, PublicKey, SecretKey, Tag,
    Timestamp as NostrTimestamp,
};
use sha2::{Digest, Sha256};
use tokio::runtime::{Builder, Runtime};
use transport_nostr_peeler::{
    KIND_MARMOT_PQ_WELCOME_RUMOR, MARMOT_PQ_WELCOME_MIN_LEN_0X647A, MARMOT_PQ_WELCOME_VERSION,
    NostrInboxSealer, NostrTransportEvent, gift_wrap_rumor, seal_pq_welcome_v1,
};
use zeroize::Zeroizing;

use crate::MAX_INPUT_BYTES;
use crate::cursor::BoundedCursor;

const SENDER_SECRET: [u8; 32] = [0x21; 32];
const RECEIVER_SECRET: [u8; 32] = [0x42; 32];
const FIXED_TIMESTAMP: Timestamp = Timestamp(1_700_000_000);
/// QUIC varint prefix of a 1,216-byte `public_key<1..8192>` (`0x4000 | 1216`).
const WRAP_PK_LEN_PREFIX: [u8; 2] = [0x44, 0xc0];
/// Cap on the input bytes a rumor carries, so the base64 rumor still fits the
/// 65,535-byte NIP-44 plaintext limit of the seal that wraps it.
const MAX_RUMOR_PAYLOAD: usize = 16 * 1024;

thread_local! {
    static PQ_WELCOME_RT: RefCell<Runtime> = RefCell::new(
        Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("build current-thread runtime without network io"),
    );
}

/// Which wrap key a mode-3 or mode-4 envelope is sealed to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WrapSlot {
    /// Retained published-KeyPackage key: opens.
    Published,
    /// Retained ReInit key: opens.
    Reinit,
    /// Retained, but its `not_after` has passed: never opens.
    Expired,
    /// Never retained by the receiver: never opens.
    Unretained,
}

/// Slots in selector order (selector byte modulo 4).
pub const WRAP_SLOTS: [WrapSlot; 4] = [
    WrapSlot::Published,
    WrapSlot::Reinit,
    WrapSlot::Expired,
    WrapSlot::Unretained,
];

impl WrapSlot {
    const fn index(self) -> u8 {
        match self {
            Self::Published => 0,
            Self::Reinit => 1,
            Self::Expired => 2,
            Self::Unretained => 3,
        }
    }

    /// Whether the receiver can open an envelope sealed to this slot.
    #[must_use]
    pub const fn opens(self) -> bool {
        matches!(self, Self::Published | Self::Reinit)
    }
}

struct WrapKeyPair {
    target: PqWelcomeWrapTarget,
    local: LocalWelcomeWrapKey,
}

fn hpke() -> Hpke<HpkeRustCrypto> {
    Hpke::<HpkeRustCrypto>::try_new(
        Mode::Base,
        KemAlgorithm::XWingDraft06,
        KdfAlgorithm::HkdfSha384,
        AeadAlgorithm::ChaCha20Poly1305,
    )
    .expect("MLKEM768-X25519 HPKE suite is available")
}

/// Deterministic wrap keys, one per [`WrapSlot`].
fn wrap_keys() -> &'static [WrapKeyPair; 4] {
    static KEYS: OnceLock<[WrapKeyPair; 4]> = OnceLock::new();
    KEYS.get_or_init(|| {
        WRAP_SLOTS.map(|slot| {
            let i = slot.index();
            let (sk, pk) = hpke()
                .derive_key_pair(&[0x10 * (i + 1); 32])
                .expect("derive deterministic wrap key")
                .into_keys();
            let delivery_kind = if slot == WrapSlot::Reinit {
                PQ_WELCOME_DELIVERY_KIND_REINIT
            } else {
                PQ_WELCOME_DELIVERY_KIND_PUBLISHED
            };
            let key_package_ref = vec![0xa0 + i; 32];
            let wrap_pk = pk.as_slice().to_vec();
            WrapKeyPair {
                target: PqWelcomeWrapTarget {
                    kem_id: NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519,
                    wrap_pk: wrap_pk.clone(),
                    key_package_ref: key_package_ref.clone(),
                    delivery_kind,
                },
                local: LocalWelcomeWrapKey {
                    key_package_ref,
                    kem_id: NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519,
                    wrap_pk,
                    wrap_sk: Zeroizing::new(sk.as_slice().to_vec()),
                    created_at: Timestamp(FIXED_TIMESTAMP.0 - 3_600),
                    not_after: (slot == WrapSlot::Expired).then_some(FIXED_TIMESTAMP),
                    delivery_kind,
                },
            }
        })
    })
}

/// The public wrap target of `slot`'s key, as a sender reads it from a KeyPackage.
#[must_use]
pub fn wrap_target(slot: WrapSlot) -> PqWelcomeWrapTarget {
    wrap_keys()[usize::from(slot.index())].target.clone()
}

/// A `WelcomeWrapKeySource` exposing the deterministic retained wrap keys
/// (`Published`, `Reinit`, and `Expired`, excluding `Unretained`).
pub(crate) fn retained_wrap_key_source() -> Arc<dyn WelcomeWrapKeySource> {
    Arc::new(RetainedWrapKeys)
}

struct RetainedWrapKeys;

impl WelcomeWrapKeySource for RetainedWrapKeys {
    fn local_welcome_wrap_keys(&self) -> Result<Vec<LocalWelcomeWrapKey>, PeelerError> {
        Ok(wrap_keys()
            .iter()
            .zip(WRAP_SLOTS)
            .filter(|(_, slot)| *slot != WrapSlot::Unretained)
            .map(|(pair, _)| pair.local.clone())
            .collect())
    }
}

struct FixedClock;

impl WallClock for FixedClock {
    fn now(&self) -> Timestamp {
        FIXED_TIMESTAMP
    }

    fn now_ms(&self) -> u64 {
        FIXED_TIMESTAMP.0 * 1_000
    }
}

fn fixed_keys(raw: [u8; 32]) -> Keys {
    Keys::new(SecretKey::from_slice(&raw).expect("valid fixed secp256k1 secret key"))
}

/// The receiver's public key, which mode-3 envelopes bind in their HPKE info.
#[must_use]
pub fn receiver_public_key() -> PublicKey {
    fixed_keys(RECEIVER_SECRET).public_key()
}

fn sealer(secret: [u8; 32]) -> NostrInboxSealer {
    NostrInboxSealer::new(Arc::new(fixed_keys(secret)), Arc::new(FixedClock))
        .with_welcome_wrap_key_source(Arc::new(RetainedWrapKeys))
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    PQ_WELCOME_RT.with(|rt| rt.borrow().block_on(future))
}

/// What one input reached, so the corpus replay can pin each seed's branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The `0x8014` decoder admitted the value.
    WrapKeyAdmitted,
    /// The `0x8014` decoder rejected the value.
    WrapKeyRejected,
    /// The rumor opened as a PQ Welcome.
    Opened,
    /// No retained, unexpired wrap key opened the envelope.
    NotAddressed,
    /// The rumor or envelope failed as malformed.
    Malformed,
    /// Any other unseal failure.
    OtherError,
    /// The sender refused to seal (an invalid ratchet-tree reference).
    SealRefused,
}

/// Bounded entrypoint for Seam 9 (`kind 442` and `0x8014`).
pub fn fuzz_pq_welcome(raw: &[u8]) {
    let _ = pq_welcome_outcome(raw);
}

/// Runs one input and reports the branch it reached; every invariant is
/// asserted on the way.
pub fn pq_welcome_outcome(raw: &[u8]) -> Outcome {
    let mut cursor = BoundedCursor::new(&raw[..raw.len().min(MAX_INPUT_BYTES)]);
    match cursor.take_u8() % 5 {
        0 => wrap_key_outcome(check_wrap_key_decode(cursor.rest()).is_some()),
        1 => fuzz_near_valid_wrap_key(&mut cursor),
        2 => fuzz_raw_pq_welcome_rumor(&mut cursor),
        3 => fuzz_harness_sealed_plaintext(&mut cursor),
        _ => fuzz_production_round_trip(&mut cursor),
    }
}

const fn wrap_key_outcome(admitted: bool) -> Outcome {
    if admitted {
        Outcome::WrapKeyAdmitted
    } else {
        Outcome::WrapKeyRejected
    }
}

fn unseal_outcome<T>(result: &Result<T, PeelerError>) -> Outcome {
    match result {
        Ok(_) => Outcome::Opened,
        Err(PeelerError::NotAddressedToThisDevice) => Outcome::NotAddressed,
        Err(PeelerError::Malformed(_)) => Outcome::Malformed,
        Err(_) => Outcome::OtherError,
    }
}

/// An admitted `0x8014` value is canonical: it re-encodes to the same bytes.
fn check_wrap_key_decode(bytes: &[u8]) -> Option<NostrWelcomeWrapKeyV1> {
    let decoded = decode_nostr_welcome_wrap_key_v1(bytes).ok()?;
    assert_eq!(
        encode_nostr_welcome_wrap_key_v1(&decoded).as_deref(),
        Ok(bytes),
        "an admitted 0x8014 value re-encodes byte for byte"
    );
    Some(decoded)
}

fn fuzz_near_valid_wrap_key(cursor: &mut BoundedCursor<'_>) -> Outcome {
    let mut public_key = wrap_target(WrapSlot::Published).wrap_pk;
    let offset = usize::from(cursor.take_u16()) % NOSTR_WELCOME_WRAP_KEY_MLKEM768_X25519_PK_LEN;
    for (slot, byte) in public_key[offset..]
        .iter_mut()
        .zip(cursor.take_bytes(NOSTR_WELCOME_WRAP_KEY_MLKEM768_X25519_PK_LEN))
    {
        *slot ^= byte;
    }
    let mut encoded = NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519
        .to_be_bytes()
        .to_vec();
    encoded.extend_from_slice(&WRAP_PK_LEN_PREFIX);
    encoded.extend_from_slice(&public_key);
    let decoded = check_wrap_key_decode(&encoded);
    assert_eq!(
        decoded.is_some(),
        validate_mlkem768_x25519_public_key(&public_key).is_ok(),
        "a framed 0x8014 value is admitted exactly when its public key validates"
    );
    if decoded.is_some() {
        let target = PqWelcomeWrapTarget {
            wrap_pk: public_key,
            ..wrap_target(WrapSlot::Published)
        };
        assert!(
            seal_pq_welcome_v1(&receiver_public_key(), &target, b"welcome", None).is_ok(),
            "a sender can seal to every 0x8014 key a receiver's KeyPackage may carry"
        );
    }
    wrap_key_outcome(decoded.is_some())
}

fn fuzz_raw_pq_welcome_rumor(cursor: &mut BoundedCursor<'_>) -> Outcome {
    let tagged = cursor.take_bool();
    let selector = cursor.take_u8();
    let rest = rumor_payload(cursor);
    let content = match selector % 3 {
        0 => BASE64_STANDARD.encode(rest),
        1 => {
            let mut envelope = vec![MARMOT_PQ_WELCOME_VERSION];
            envelope.extend_from_slice(&NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519.to_be_bytes());
            envelope.extend_from_slice(rest);
            BASE64_STANDARD.encode(envelope)
        }
        _ => String::from_utf8_lossy(rest).into_owned(),
    };
    let tags = if tagged {
        vec![Tag::custom("e", ["00".repeat(32)])]
    } else {
        Vec::new()
    };
    let message = gift_wrapped_rumor(content, tags);
    let result = block_on(sealer(RECEIVER_SECRET).unseal_with_provenance(&message));
    let outcome = unseal_outcome(&result);
    if let Ok((peeled, _)) = &result {
        assert_opened_by_retained_key(&peeled.content);
    }
    if tagged {
        assert_eq!(
            outcome,
            Outcome::Malformed,
            "a tagged kind 442 rumor fails as Malformed"
        );
    }
    outcome
}

fn fuzz_harness_sealed_plaintext(cursor: &mut BoundedCursor<'_>) -> Outcome {
    let slot = WRAP_SLOTS[usize::from(cursor.take_u8()) % WRAP_SLOTS.len()];
    let framed = cursor.take_bool();
    let payload = rumor_payload(cursor);
    let plaintext =
        if framed { frame_payload(payload) } else { None }.unwrap_or_else(|| payload.to_vec());
    let envelope = harness_seal(slot, &receiver_public_key(), &plaintext);
    let truncated = envelope.len() < MARMOT_PQ_WELCOME_MIN_LEN_0X647A;
    let message = gift_wrapped_rumor(BASE64_STANDARD.encode(envelope), Vec::new());
    let result = block_on(sealer(RECEIVER_SECRET).unseal_with_provenance(&message));
    let outcome = unseal_outcome(&result);
    if truncated {
        assert_eq!(
            outcome,
            Outcome::Malformed,
            "an envelope under the minimum length fails before any key is tried"
        );
        return outcome;
    }
    if !slot.opens() {
        assert_eq!(
            outcome,
            Outcome::NotAddressed,
            "an envelope sealed to an expired or unretained key never opens"
        );
        return outcome;
    }
    match &result {
        Ok((peeled, _)) => {
            let target = wrap_target(slot);
            assert_eq!(
                assert_opened_by_retained_key(&peeled.content),
                (target.delivery_kind, target.key_package_ref.as_slice()),
                "the Welcome reports the wrap key that opened it"
            );
        }
        Err(_) => assert_eq!(
            outcome,
            Outcome::Malformed,
            "once decapsulation succeeds, the only failure is a malformed payload"
        ),
    }
    outcome
}

fn fuzz_production_round_trip(cursor: &mut BoundedCursor<'_>) -> Outcome {
    let slot = WRAP_SLOTS[usize::from(cursor.take_u8()) % WRAP_SLOTS.len()];
    let mut welcome_bytes = cursor.take_bytes(4096);
    if welcome_bytes.is_empty() {
        welcome_bytes.push(0x42);
    }
    let ratchet_tree = cursor.take_bool().then(|| take_ratchet_tree(cursor));
    let target = wrap_target(slot);
    let outbound = OutboundWelcome {
        local_id: MessageId::new([0x07; 32]),
        recipient: MemberId::new(receiver_public_key().to_bytes().to_vec()),
        payload: EncryptedPayload {
            ciphertext: welcome_bytes.clone(),
            aad: Vec::new(),
        },
        metadata: Some(WelcomeMetadata {
            key_package_event_id: MessageId::new([0x44; 32]),
            key_package_ref: Some(target.key_package_ref.clone()),
            relays: vec![TransportEndpoint("wss://relay.example".into())],
            ratchet_tree_reference: ratchet_tree.clone(),
            pq_wrap: Some(target.clone()),
        }),
    };
    block_on(async {
        let sender = sealer(SENDER_SECRET);
        let sealed = match sender.seal_welcome(&outbound).await {
            Ok(sealed) => sealed,
            Err(_) => {
                assert!(
                    ratchet_tree
                        .as_ref()
                        .is_some_and(|tree| tree.validate().is_err()),
                    "the sealer refuses a PQ Welcome only for an invalid ratchet-tree reference"
                );
                return Outcome::SealRefused;
            }
        };
        assert!(
            sender.unseal(&sealed).await.is_err(),
            "a PQ Welcome opens only for its recipient"
        );
        let opened = sealer(RECEIVER_SECRET).unseal(&sealed).await;
        if !slot.opens() {
            assert!(
                matches!(opened, Err(PeelerError::NotAddressedToThisDevice)),
                "a Welcome sealed to an expired or unretained key never opens"
            );
            return Outcome::NotAddressed;
        }
        let peeled = opened.expect("a Welcome sealed to a retained key opens");
        assert_eq!(
            assert_opened_by_retained_key(&peeled.content),
            (target.delivery_kind, target.key_package_ref.as_slice()),
        );
        let PeeledContent::Welcome {
            bytes,
            ratchet_tree_reference,
            ..
        } = peeled.content
        else {
            unreachable!("checked above");
        };
        assert_eq!(bytes, welcome_bytes, "Welcome bytes survive the round trip");
        assert_eq!(
            ratchet_tree_reference, ratchet_tree,
            "the ratchet-tree reference survives the round trip"
        );
        Outcome::Opened
    })
}

fn rumor_payload<'a>(cursor: &BoundedCursor<'a>) -> &'a [u8] {
    let rest = cursor.rest();
    &rest[..rest.len().min(MAX_RUMOR_PAYLOAD)]
}

/// Asserts `content` is a PQ Welcome opened by a key the receiver may use and
/// returns its `(delivery_kind, key_package_ref)`.
fn assert_opened_by_retained_key(content: &PeeledContent) -> (u8, &[u8]) {
    let PeeledContent::Welcome {
        bytes,
        created_at,
        key_package_event_id,
        ratchet_tree_reference,
        pq_welcome: Some(provenance),
        ..
    } = content
    else {
        panic!("a kind 442 rumor opens only as a PQ Welcome");
    };
    assert!(!bytes.is_empty(), "an opened PQ Welcome is never empty");
    assert!(
        created_at.is_none() && key_package_event_id.is_none(),
        "a PQ Welcome carries no sender-chosen timestamp or KeyPackage event id"
    );
    if let Some(tree) = ratchet_tree_reference {
        assert_eq!(tree.validate(), Ok(()), "a decoded ratchet tree validates");
    }
    assert!(
        [WrapSlot::Published, WrapSlot::Reinit].iter().any(|slot| {
            let target = wrap_target(*slot);
            target.delivery_kind == provenance.delivery_kind
                && target.key_package_ref == provenance.key_package_ref
        }),
        "only a retained, unexpired wrap key opens a PQ Welcome"
    );
    (provenance.delivery_kind, &provenance.key_package_ref)
}

/// Wraps `payload` in the inner plaintext framing: `uint32_be(len)`, the
/// payload, then zero padding to the `marmot_padded_len` bucket.
#[must_use]
pub fn frame_payload(payload: &[u8]) -> Option<Vec<u8>> {
    let padded = marmot_padded_len(payload.len()).ok()?;
    let mut plain = u32::try_from(payload.len()).ok()?.to_be_bytes().to_vec();
    plain.extend_from_slice(payload);
    plain.resize(4 + padded, 0x00);
    Some(plain)
}

/// HPKE-seals `plaintext` to `slot`'s wrap key bound to `recipient`, as any
/// holder of the recipient's published KeyPackage can, and returns the
/// `MarmotPqWelcomeV1` envelope.
#[must_use]
pub fn harness_seal(slot: WrapSlot, recipient: &PublicKey, plaintext: &[u8]) -> Vec<u8> {
    let target = wrap_target(slot);
    // `MarmotPqWelcomeV1` HPKE info (120 bytes): label, version, kem_id,
    // delivery_kind, recipient key, SHA-256 of the wrap key and the KeyPackageRef.
    let mut info = b"marmot-pq-welcome-v1".to_vec();
    info.push(MARMOT_PQ_WELCOME_VERSION);
    info.extend_from_slice(&target.kem_id.to_be_bytes());
    info.push(target.delivery_kind);
    info.extend_from_slice(&recipient.to_bytes());
    info.extend_from_slice(&Sha256::digest(&target.wrap_pk));
    info.extend_from_slice(&Sha256::digest(&target.key_package_ref));
    let (enc, ciphertext) = hpke()
        .seal(
            &HpkePublicKey::new(target.wrap_pk),
            &info,
            &[],
            plaintext,
            None,
            None,
            None,
        )
        .expect("HPKE seal to a valid wrap key");
    let mut envelope = vec![MARMOT_PQ_WELCOME_VERSION];
    envelope.extend_from_slice(&target.kem_id.to_be_bytes());
    envelope.extend_from_slice(&enc);
    envelope.extend_from_slice(&ciphertext);
    envelope
}

fn gift_wrapped_rumor(content: String, tags: Vec<Tag>) -> TransportMessage {
    let sender = fixed_keys(SENDER_SECRET);
    let rumor = EventBuilder::new(Kind::Custom(KIND_MARMOT_PQ_WELCOME_RUMOR), content)
        .tags(tags)
        .custom_created_at(NostrTimestamp::from_secs(FIXED_TIMESTAMP.0))
        .finalize_unsigned(sender.public_key());
    let wrap = block_on(gift_wrap_rumor(
        Arc::new(sender),
        receiver_public_key(),
        rumor,
    ))
    .expect("a kind 442 rumor gift-wraps");
    NostrTransportEvent::from_nostr_event(&wrap)
        .and_then(|event| event.to_transport_message())
        .expect("a gift wrap converts to a transport message")
}

fn take_ratchet_tree(cursor: &mut BoundedCursor<'_>) -> RatchetTreeReference {
    let blob_sha256 = cursor.take_exact::<32>();
    let canonical = cursor.take_bool();
    let count = cursor.take_collection_len(5);
    let locators = (0..count)
        .map(|idx| {
            if canonical {
                RatchetTreeLocator::canonical_blossom_v1(
                    &format!("https://blossom-{idx}.example"),
                    &blob_sha256,
                )
                .expect("canonical blossom locator")
            } else {
                RatchetTreeLocator {
                    kind: cursor.take_string(70),
                    value: cursor.take_string(300),
                }
            }
        })
        .collect();
    RatchetTreeReference {
        version: cursor.take_u8() % 3,
        blob_sha256,
        blob_size: u32::from_be_bytes(cursor.take_exact::<4>()),
        available_until: cursor.take_u64(),
        locators,
    }
}
