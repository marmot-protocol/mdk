//! Seam 12 fuzz target: post-quantum app wire parsers (`marmot-push-v2`,
//! `cgka-engine::push_v2` verification, kind `478` PQ seed JSON, and kind `473`
//! `HistoryDelivery`).
//!
//! Modes (selector byte `% 8`):
//!
//! - 0: `parse_push_repair_ask_v2` (with structural JSON bounds check).
//! - 1: `parse_encrypted_token_v2_header` on raw and exact-2170-byte inputs.
//! - 2: `parse_push_gossip_v2` across kinds `447`, `448`, `449`, and invalid kinds.
//! - 3: `parse_notification_trigger_parts_v2` & `parse_notification_trigger_rumor_v2`
//!   parity and round-trip checks.
//! - 4: `cgka_engine::push_v2` signing & ratchet-tree verification under both
//!   classical (`0x0001` Ed25519) and post-quantum (`0x0020` ML-DSA-44) groups,
//!   plus canonical `PushSignedRecordV2` encoding bounds.
//! - 5: kind `478` `decode_account_pq_seed` (with structural JSON bounds check).
//! - 6: kind `473` `HistoryDelivery::decode` (with `MAX_HISTORY_DELIVERY_CONTENT_BYTES`
//!   and structural JSON bounds check).
//! - 7: structured valid + mutated kind `478` and kind `473` (inline PQ + Blossom)
//!   round-trip and fail-closed checks.

use std::cell::OnceCell;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use cgka_engine::account_identity_proof::{
    AccountIdentityProofRequest, AccountIdentityProofSigner, AccountIdentityProofV3Request,
    AccountIdentityProofV3Signer, MlDsa44ProofKeyPair,
};
use cgka_engine::{
    Ciphersuite, DEFAULT_CIPHERSUITE, Engine, EngineBuilder, FeatureRegistry,
    PushRecordV2VerificationInput,
};
use cgka_traits::app_components::{
    ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID, LEAF_INSTANCE_COMPONENT_ID, LeafInstanceV1,
    ML_DSA_44_PUBLIC_KEY_LEN, ML_DSA_44_SIGNATURE_LEN, default_group_components,
};
use cgka_traits::capabilities::{CapabilityRequirement, RequirementLevel};
use cgka_traits::engine::{CreateGroupOptions, CreateGroupRequest};
use cgka_traits::error::PeelerError;
use cgka_traits::group::ProtocolProfile;
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::ingest::PeeledMessage;
use cgka_traits::peeler::{PreparedGroupMessage, TransportPeeler};
use cgka_traits::push_notifications::{
    PUSH_ENCRYPTED_TOKEN_V2_LEN, PUSH_NOTIFICATIONS_V2_CAPABILITY, PUSH_NOTIFICATIONS_V2_FEATURE,
    PUSH_PLATFORM_APNS_BYTE, PUSH_PLATFORM_FCM_BYTE, PushSignedRecordV2, PushSignedRecordV2Payload,
    encode_push_signed_record_v2, push_record_v2_sign_content, record_digest_v2,
};
use cgka_traits::transport::{EncryptedPayload, Timestamp, TransportMessage};
use cgka_traits::types::GroupId;
use cgka_traits::{EntropySource, WallClock};
use marmot_app::{
    DeliveredBundle, HistoryDelivery, KIND_MARMOT_NOTIFICATION_RUMOR,
    MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST, MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL,
    MARMOT_APP_EVENT_KIND_PUSH_TOKEN_UPDATE, MAX_HISTORY_DELIVERY_CONTENT_BYTES,
    PUSH_V2_MAX_NOTIFICATION_TRIGGER_BYTES, PUSH_VERSION_V2, PushGossipActionV2,
    build_notification_rumor_content_v2, decode_account_pq_seed, encode_account_pq_seed,
    parse_encrypted_token_v2_header, parse_notification_trigger_parts_v2,
    parse_notification_trigger_rumor_v2, parse_push_gossip_v2, parse_push_repair_ask_v2,
};
use nostr::prelude::{
    EventBuilder, FinalizeEvent, FinalizeUnsignedEvent, Keys, Kind, SecretKey, Tag,
    Timestamp as NostrTimestamp,
};
use storage_sqlite::SqliteAccountStorage;

use crate::MAX_INPUT_BYTES;
use crate::cursor::BoundedCursor;
use crate::json_bounds::validate_default_json_bounds;

const FIXED_TIMESTAMP_SECS: u64 = 1_700_000_000;
const PUSH_SIGNER_SECRET: [u8; 32] = [0x35; 32];
const PUSH_SIGNER_PQ_SEED: [u8; 32] = [0x79; 32];
const PQ_SUITE: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;

/// Branch reached by one `pq_app_wire` input so corpus replay can pin seeds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Parser admitted a valid payload and verified all invariants.
    Admitted,
    /// Parser rejected a malformed, invalid, or oversized payload cleanly.
    Rejected,
    /// Raw JSON rejected by pre-parse structural depth/collection bounds.
    BoundsRejected,
    /// Push v2 engine sign/verify + mutation fail-closed check completed.
    PushV2EngineChecked,
    /// Structured kind-478 / kind-473 round-trip and mutation check completed.
    StructuredChecked,
}

/// Bounded entrypoint for Seam 12 (push v2, kind 478, and `HistoryDelivery`).
pub fn fuzz_pq_app_wire(raw: &[u8]) {
    let _ = pq_app_wire_outcome(raw);
}

/// Runs one input and reports the branch reached while asserting wire-parser
/// and push-v2 verification invariants.
pub fn pq_app_wire_outcome(raw: &[u8]) -> Outcome {
    let mut cursor = BoundedCursor::new(&raw[..raw.len().min(MAX_INPUT_BYTES)]);
    match cursor.take_u8() % 8 {
        0 => fuzz_push_repair_ask_v2_raw(cursor.rest()),
        1 => fuzz_encrypted_token_v2_header(&mut cursor),
        2 => {
            let kind = pick_push_gossip_kind(&mut cursor);
            fuzz_push_gossip_v2_raw(kind, cursor.rest())
        }
        3 => fuzz_notification_trigger_v2(&mut cursor),
        4 => fuzz_push_v2_engine_verification(&mut cursor),
        5 => fuzz_account_pq_seed_raw(cursor.rest()),
        6 => fuzz_history_delivery_raw(cursor.rest()),
        _ => fuzz_structured_device_group_wire(&mut cursor),
    }
}

/// Check structural raw-JSON bounds before invoking `parse_push_repair_ask_v2`.
pub fn fuzz_raw_push_repair_ask_json_bytes(raw_json: &[u8]) -> bool {
    fuzz_push_repair_ask_v2_raw(raw_json) != Outcome::BoundsRejected
}

/// Check structural raw-JSON bounds before invoking `parse_push_gossip_v2`.
pub fn fuzz_raw_push_gossip_json_bytes(kind: u64, raw_json: &[u8]) -> bool {
    fuzz_push_gossip_v2_raw(kind, raw_json) != Outcome::BoundsRejected
}

/// Check structural raw-JSON bounds before invoking `decode_account_pq_seed`.
pub fn fuzz_raw_account_pq_seed_json_bytes(raw_json: &[u8]) -> bool {
    fuzz_account_pq_seed_raw(raw_json) != Outcome::BoundsRejected
}

/// Check structural raw-JSON bounds before invoking `HistoryDelivery::decode`.
pub fn fuzz_raw_history_delivery_json_bytes(raw_json: &[u8]) -> bool {
    fuzz_history_delivery_raw(raw_json) != Outcome::BoundsRejected
}

fn pick_push_gossip_kind(cursor: &mut BoundedCursor<'_>) -> u64 {
    match cursor.take_u8() % 5 {
        0 => MARMOT_APP_EVENT_KIND_PUSH_TOKEN_UPDATE,
        1 => MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST,
        2 => MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL,
        3 => 446,
        _ => u64::from(cursor.take_u16()),
    }
}

fn fuzz_push_repair_ask_v2_raw(raw: &[u8]) -> Outcome {
    if validate_default_json_bounds(raw).is_err() {
        return Outcome::BoundsRejected;
    }
    let text = String::from_utf8_lossy(raw);
    match parse_push_repair_ask_v2(&text) {
        Some(have) => {
            assert!(
                have.len() <= 4_096,
                "push v2 repair ask have set must respect 4096-element bound"
            );
            Outcome::Admitted
        }
        None => Outcome::Rejected,
    }
}

fn fuzz_encrypted_token_v2_header(cursor: &mut BoundedCursor<'_>) -> Outcome {
    let exact_len_mode = cursor.take_bool();
    if exact_len_mode {
        let mut buf = [0_u8; PUSH_ENCRYPTED_TOKEN_V2_LEN];
        let rest = cursor.rest();
        let copy = rest.len().min(buf.len());
        buf[..copy].copy_from_slice(&rest[..copy]);
        let (kem_id, key_id) =
            parse_encrypted_token_v2_header(&buf).expect("exact 2170-byte buffer parses header");
        assert_eq!(kem_id, u16::from_be_bytes([buf[0], buf[1]]));
        assert_eq!(key_id, buf[2..10]);
        return Outcome::Admitted;
    }
    let rest = cursor.rest();
    match parse_encrypted_token_v2_header(rest) {
        Ok((kem_id, key_id)) => {
            assert_eq!(rest.len(), PUSH_ENCRYPTED_TOKEN_V2_LEN);
            assert_eq!(kem_id, u16::from_be_bytes([rest[0], rest[1]]));
            assert_eq!(key_id, rest[2..10]);
            Outcome::Admitted
        }
        Err(_) => {
            assert_ne!(rest.len(), PUSH_ENCRYPTED_TOKEN_V2_LEN);
            Outcome::Rejected
        }
    }
}

fn fuzz_push_gossip_v2_raw(kind: u64, raw: &[u8]) -> Outcome {
    if validate_default_json_bounds(raw).is_err() {
        return Outcome::BoundsRejected;
    }
    let text = String::from_utf8_lossy(raw);
    let group_id_hex = "ab".repeat(16);
    match parse_push_gossip_v2(kind, &group_id_hex, &text) {
        Ok(PushGossipActionV2::Upsert(records)) => {
            assert!(matches!(
                kind,
                MARMOT_APP_EVENT_KIND_PUSH_TOKEN_UPDATE | MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST
            ));
            assert!(records.len() <= 32);
            for record in &records {
                assert_eq!(record.group_id_hex, group_id_hex);
                assert_eq!(record.encrypted_token.len(), PUSH_ENCRYPTED_TOKEN_V2_LEN);
            }
            Outcome::Admitted
        }
        Ok(PushGossipActionV2::Remove(removals)) => {
            assert_eq!(kind, MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL);
            assert!(removals.len() <= 32);
            Outcome::Admitted
        }
        Err(_) => Outcome::Rejected,
    }
}

fn fuzz_notification_trigger_v2(cursor: &mut BoundedCursor<'_>) -> Outcome {
    let kind = match cursor.take_u8() % 3 {
        0 => KIND_MARMOT_NOTIFICATION_RUMOR,
        1 => 445,
        _ => u64::from(cursor.take_u16()),
    };
    let valid_tags = cursor.take_bool();
    let tags: Vec<Vec<String>> = if valid_tags {
        vec![vec!["v".to_owned(), PUSH_VERSION_V2.to_owned()]]
    } else {
        let count = cursor.take_collection_len(4);
        (0..count)
            .map(|_| {
                let argc = cursor.take_collection_len(3).max(1);
                (0..argc).map(|_| cursor.take_string(24)).collect()
            })
            .collect()
    };

    let content = match cursor.take_u8() % 3 {
        0 => {
            // Valid chunk-aligned base64 payload (1..=3 chunks of 2170 bytes) built from cursor.
            let chunk_count = usize::from(cursor.take_u8() % 3) + 1;
            let fill = cursor.take_u8();
            let chunks: Vec<Vec<u8>> = (0..chunk_count)
                .map(|i| vec![fill.wrapping_add(i as u8); PUSH_ENCRYPTED_TOKEN_V2_LEN])
                .collect();
            build_notification_rumor_content_v2(&chunks)
                .expect("1..=3 2170-byte chunks build trigger content")
        }
        1 => {
            // Raw base64 of arbitrary cursor bytes (tests truncated / non-multiple lengths).
            let raw_bytes = cursor.take_bytes(PUSH_ENCRYPTED_TOKEN_V2_LEN + 64);
            BASE64_STANDARD.encode(raw_bytes)
        }
        _ => String::from_utf8_lossy(cursor.rest()).into_owned(),
    };

    let parts_res = parse_notification_trigger_parts_v2(kind, &tags, &content);

    // Check rumor-wrapper parity when kind fits u16 and every tag is non-empty.
    if let Ok(kind_u16) = u16::try_from(kind)
        && tags.iter().all(|t| !t.is_empty())
    {
        let nostr_tags: Vec<Tag> = tags
            .iter()
            .filter_map(|t| Tag::parse(t.clone()).ok())
            .collect();
        if nostr_tags.len() == tags.len() {
            let sender = Keys::new(SecretKey::from_slice(&PUSH_SIGNER_SECRET).expect("valid key"));
            let rumor = EventBuilder::new(Kind::Custom(kind_u16), content.clone())
                .tags(nostr_tags)
                .custom_created_at(NostrTimestamp::from_secs(FIXED_TIMESTAMP_SECS))
                .finalize_unsigned(sender.public_key());
            let rumor_res = parse_notification_trigger_rumor_v2(&rumor);
            assert_eq!(
                parts_res.as_ref().ok(),
                rumor_res.as_ref().ok(),
                "parse_notification_trigger_parts_v2 and parse_notification_trigger_rumor_v2 must agree"
            );
        }
    }

    match parts_res {
        Ok(chunks) => {
            assert!(!chunks.is_empty());
            assert!(
                chunks.len() * PUSH_ENCRYPTED_TOKEN_V2_LEN
                    <= PUSH_V2_MAX_NOTIFICATION_TRIGGER_BYTES
            );
            let vecs: Vec<Vec<u8>> = chunks.iter().map(|c| c.to_vec()).collect();
            let rebuilt = build_notification_rumor_content_v2(&vecs)
                .expect("parsed trigger chunks re-encode cleanly");
            assert_eq!(
                rebuilt, content,
                "admitted push-v2 notification trigger must be canonical base64"
            );
            Outcome::Admitted
        }
        Err(_) => Outcome::Rejected,
    }
}

struct FixedClock;

impl WallClock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp(FIXED_TIMESTAMP_SECS)
    }

    fn now_ms(&self) -> u64 {
        FIXED_TIMESTAMP_SECS * 1_000
    }
}

struct DeterministicEntropy(u8);

impl EntropySource for DeterministicEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) {
        for (i, slot) in dest.iter_mut().enumerate() {
            *slot = self.0.wrapping_add(i as u8);
        }
    }
}

struct NoopPeeler;

impl TransportPeeler for NoopPeeler {
    fn peel_group_message(
        &self,
        _msg: &PreparedGroupMessage<'_>,
        _ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        Err(PeelerError::DecryptFailed)
    }

    fn wrap_group_message(
        &self,
        _payload: &EncryptedPayload,
        _ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        Err(PeelerError::WrapFailed("noop".into()))
    }
}

struct HarnessProofSigner {
    keys: Keys,
    pq: MlDsa44ProofKeyPair,
}

impl AccountIdentityProofSigner for HarnessProofSigner {
    fn sign_account_identity_proof(
        &self,
        request: &AccountIdentityProofRequest,
    ) -> Result<[u8; 64], String> {
        let event = request
            .proof_event()
            .and_then(|ev| ev.finalize(&self.keys).map_err(|e| e.to_string()))?;
        request.signature_from_signed_event(event)
    }
}

impl AccountIdentityProofV3Signer for HarnessProofSigner {
    fn pq_public_key(&self) -> [u8; ML_DSA_44_PUBLIC_KEY_LEN] {
        self.pq.public_key()
    }

    fn sign_classical_v3_proof(
        &self,
        request: &AccountIdentityProofV3Request,
    ) -> Result<[u8; 64], String> {
        let event = request
            .proof_event()
            .and_then(|ev| ev.finalize(&self.keys).map_err(|e| e.to_string()))?;
        request.signature_from_signed_event(event)
    }

    fn sign_pq_v3_proof(&self, tbs: &[u8]) -> Result<[u8; ML_DSA_44_SIGNATURE_LEN], String> {
        self.pq.sign_hedged(tbs, &DeterministicEntropy(0x41))
    }
}

struct PushV2EngineFixture {
    engine: Engine<SqliteAccountStorage>,
    classical_group: GroupId,
    pq_group: GroupId,
    member_id: [u8; 32],
}

fn with_push_v2_engine_fixture<R>(f: impl FnOnce(&PushV2EngineFixture) -> R) -> R {
    thread_local! {
        static FIXTURE: OnceCell<PushV2EngineFixture> = const { OnceCell::new() };
    }
    FIXTURE.with(|cell| {
        let fixture = cell.get_or_init(|| {
            let storage = SqliteAccountStorage::in_memory_for_test()
                .expect("in-memory sqlite for push_v2 fuzz fixture");
            let keys =
                Keys::new(SecretKey::from_slice(&PUSH_SIGNER_SECRET).expect("valid secret key"));
            let member_id = keys.public_key().to_bytes();
            let signer = Arc::new(HarnessProofSigner {
                keys,
                pq: MlDsa44ProofKeyPair::from_seed(PUSH_SIGNER_PQ_SEED),
            });
            let mut reg = FeatureRegistry::new();
            reg.register(
                PUSH_NOTIFICATIONS_V2_FEATURE,
                CapabilityRequirement {
                    requires: PUSH_NOTIFICATIONS_V2_CAPABILITY,
                    level: RequirementLevel::Optional,
                    description: "marmot-push-v2",
                },
            );
            let mut comps = default_group_components();
            comps.insert(LEAF_INSTANCE_COMPONENT_ID);
            comps.insert(ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);

            let mut engine = EngineBuilder::new(storage)
                .identity(member_id.to_vec())
                .account_identity_proof_signer(signer.clone())
                .account_identity_proof_v3_signer(signer)
                .protocol_profile(ProtocolProfile::Current)
                .supported_ciphersuites([DEFAULT_CIPHERSUITE, PQ_SUITE])
                .feature_registry(reg)
                .supported_app_components(comps)
                .maintenance_sources(Arc::new(FixedClock), Arc::new(DeterministicEntropy(0x13)))
                .peeler(Box::new(NoopPeeler))
                .build()
                .expect("build push_v2 verification engine");

            let (classical_group, _) = engine
                .create_group_with_options(
                    CreateGroupRequest {
                        name: "push-v2-classical".into(),
                        description: String::new(),
                        members: Vec::new(),
                        required_features: Vec::new(),
                        app_components: Vec::new(),
                        initial_admins: Vec::new(),
                    },
                    CreateGroupOptions {
                        ciphersuite: Some(DEFAULT_CIPHERSUITE.into()),
                        ..Default::default()
                    },
                    None,
                    None,
                )
                .expect("create classical push_v2 group");

            let (pq_group, _) = engine
                .create_group_with_options(
                    CreateGroupRequest {
                        name: "push-v2-pq".into(),
                        description: String::new(),
                        members: Vec::new(),
                        required_features: Vec::new(),
                        app_components: Vec::new(),
                        initial_admins: Vec::new(),
                    },
                    CreateGroupOptions {
                        ciphersuite: Some(PQ_SUITE.into()),
                        ..Default::default()
                    },
                    None,
                    None,
                )
                .expect("create pq push_v2 group");

            PushV2EngineFixture {
                engine,
                classical_group,
                pq_group,
                member_id,
            }
        });
        f(fixture)
    })
}

fn fuzz_push_v2_engine_verification(cursor: &mut BoundedCursor<'_>) -> Outcome {
    with_push_v2_engine_fixture(|fixture| fuzz_push_v2_engine_verification_with(fixture, cursor))
}

fn fuzz_push_v2_engine_verification_with(
    fixture: &PushV2EngineFixture,
    cursor: &mut BoundedCursor<'_>,
) -> Outcome {
    let use_pq = cursor.take_bool();
    let group_id = if use_pq {
        &fixture.pq_group
    } else {
        &fixture.classical_group
    };

    // 1. Exercise pure canonical record encoding bounds with fuzzed fields.
    let fuzzed_gid = cursor.take_bytes(300);
    let fuzzed_sig_key = cursor.take_bytes(256);
    let fuzzed_platform = cursor.take_u8();
    let fuzzed_owner_ts = cursor.take_u64();
    let fuzzed_hint = cursor.take_string(256);
    let token_blob = [cursor.take_u8(); PUSH_ENCRYPTED_TOKEN_V2_LEN];
    let fuzzed_payload = if cursor.take_bool() {
        PushSignedRecordV2Payload::Token {
            relay_hint: Some(fuzzed_hint.as_str()),
            encrypted_token: &token_blob,
        }
    } else {
        PushSignedRecordV2Payload::Removal
    };
    let fuzzed_record = PushSignedRecordV2 {
        group_id: &fuzzed_gid,
        member_id: cursor.take_exact::<32>(),
        leaf_index: u32::from(cursor.take_u16()),
        leaf_instance_id: LeafInstanceV1::new([0xaa; 32]).expect("non-zero instance"),
        leaf_signature_key: &fuzzed_sig_key,
        platform: fuzzed_platform,
        server_pubkey: cursor.take_exact::<32>(),
        token_fingerprint: cursor.take_exact::<12>(),
        owner_ts: fuzzed_owner_ts,
        payload: fuzzed_payload,
    };
    let encoded_res = encode_push_signed_record_v2(&fuzzed_record);
    assert_eq!(
        encoded_res.is_ok(),
        push_record_v2_sign_content(&fuzzed_record).is_ok()
    );
    assert_eq!(
        encoded_res.is_ok(),
        record_digest_v2(&fuzzed_record).is_ok()
    );

    // 2. Sign a real PushSignedRecordV2 under the active classical/PQ leaf,
    // verify it succeeds, and assert tampered verification fails closed.
    let platform = if cursor.take_bool() {
        PUSH_PLATFORM_APNS_BYTE
    } else {
        PUSH_PLATFORM_FCM_BYTE
    };
    let server_pubkey = cursor.take_exact::<32>();
    let token_fingerprint = cursor.take_exact::<12>();
    let owner_ts = FIXED_TIMESTAMP_SECS * 1_000 + u64::from(cursor.take_u16());
    let relay_hint = if cursor.take_bool() {
        Some("wss://relay.example".to_owned())
    } else {
        None
    };
    let is_token = cursor.take_bool();
    let payload = if is_token {
        PushSignedRecordV2Payload::Token {
            relay_hint: relay_hint.as_deref(),
            encrypted_token: &token_blob,
        }
    } else {
        PushSignedRecordV2Payload::Removal
    };

    let signed = fixture
        .engine
        .sign_push_record_v2(
            group_id,
            platform,
            server_pubkey,
            token_fingerprint,
            owner_ts,
            payload,
        )
        .expect("live push_v2 group signs record");
    if use_pq {
        assert!(
            signed.owner_sig.len() > 64,
            "0x0020 group must produce ML-DSA-44 push v2 signature"
        );
    }

    let valid_input = PushRecordV2VerificationInput {
        member_id: fixture.member_id,
        leaf_index: signed.leaf_index,
        leaf_instance_id: signed.leaf_instance_id,
        platform,
        server_pubkey,
        token_fingerprint,
        owner_ts,
        payload,
    };
    let verified = fixture
        .engine
        .verify_push_record_v2(group_id, &valid_input, &signed.owner_sig)
        .expect("verify_push_record_v2 on live group")
        .expect("freshly signed push v2 record must verify");
    assert_eq!(verified.record_digest_v2, signed.record_digest_v2);
    assert_eq!(verified.leaf_sig_key_hash, signed.leaf_sig_key_hash);

    // Tamper signature or binding fields and verify fail-closed `Ok(None)`.
    let mut bad_input = valid_input;
    let mut bad_sig = signed.owner_sig;
    match cursor.take_u8() % 6 {
        0 => {
            let idx = usize::from(cursor.take_u16()) % bad_sig.len();
            bad_sig[idx] ^= cursor.take_u8().max(1);
        }
        1 => {
            bad_input.leaf_index = bad_input.leaf_index.wrapping_add(1);
        }
        2 => {
            let mut flipped = *bad_input.leaf_instance_id.as_bytes();
            flipped[0] ^= 0xff;
            if flipped == [0; 32] {
                flipped[0] = 1;
            }
            bad_input.leaf_instance_id = LeafInstanceV1::new(flipped).expect("non-zero flipped");
        }
        3 => {
            bad_input.member_id[0] ^= 0xff;
        }
        4 => {
            bad_input.owner_ts = bad_input.owner_ts.wrapping_add(1);
        }
        _ => {
            bad_sig.clear();
        }
    }
    assert_eq!(
        fixture
            .engine
            .verify_push_record_v2(group_id, &bad_input, &bad_sig)
            .expect("tampered verify returns Ok(None)"),
        None,
        "tampered push v2 record or signature must fail closed"
    );

    Outcome::PushV2EngineChecked
}

fn fuzz_account_pq_seed_raw(raw: &[u8]) -> Outcome {
    if validate_default_json_bounds(raw).is_err() {
        return Outcome::BoundsRejected;
    }
    let text = String::from_utf8_lossy(raw);
    match decode_account_pq_seed(&text) {
        Some(msg) => {
            let reencoded = encode_account_pq_seed(&msg.to, &msg.seed);
            let round = decode_account_pq_seed(&reencoded)
                .expect("encoded kind-478 PQ seed message must decode");
            assert_eq!(round.to, msg.to);
            assert_eq!(*round.seed, *msg.seed);
            Outcome::Admitted
        }
        None => Outcome::Rejected,
    }
}

fn fuzz_history_delivery_raw(raw: &[u8]) -> Outcome {
    if raw.len() > MAX_HISTORY_DELIVERY_CONTENT_BYTES {
        let text = String::from_utf8_lossy(raw);
        assert!(
            HistoryDelivery::decode(&text).is_err(),
            "HistoryDelivery over MAX_HISTORY_DELIVERY_CONTENT_BYTES must fail closed"
        );
        return Outcome::Rejected;
    }
    if validate_default_json_bounds(raw).is_err() {
        return Outcome::BoundsRejected;
    }
    let text = String::from_utf8_lossy(raw);
    match HistoryDelivery::decode(&text) {
        Ok(delivery) => {
            let reencoded = delivery.encode();
            assert_eq!(
                reencoded, text,
                "admitted HistoryDelivery must be canonical JSON"
            );
            assert_eq!(
                HistoryDelivery::decode(&reencoded).ok().as_ref(),
                Some(&delivery),
                "HistoryDelivery must round-trip cleanly"
            );
            Outcome::Admitted
        }
        Err(_) => Outcome::Rejected,
    }
}

fn fuzz_structured_device_group_wire(cursor: &mut BoundedCursor<'_>) -> Outcome {
    if cursor.take_bool() {
        // Structured kind 478 PQ seed round-trip + fail-closed mutation.
        let to = cursor.take_exact::<32>();
        let seed = cursor.take_exact::<32>();
        let encoded = encode_account_pq_seed(&to, &seed);
        let decoded = decode_account_pq_seed(&encoded).expect("structured kind-478 decodes");
        assert_eq!(decoded.to, to);
        assert_eq!(*decoded.seed, seed);

        let mutated = match cursor.take_u8() % 4 {
            0 => encoded.replacen(r#""v":1"#, r#""v":2"#, 1),
            1 => encoded.replacen('}', r#","extra":1}"#, 1),
            2 => encoded.replacen(&hex::encode(to), &hex::encode_upper(to), 1),
            _ => encoded[..encoded.len().saturating_sub(1)].to_owned(),
        };
        if mutated != encoded.as_str() {
            assert!(
                decode_account_pq_seed(&mutated).is_none(),
                "mutated kind-478 seed payload must fail closed"
            );
        }
    } else {
        // Structured kind 473 HistoryDelivery (inline PQ 1204-byte sealed OR Blossom list).
        let chat_len = cursor.take_len(64).max(1);
        let mut chat = cursor.take_bytes(chat_len);
        if chat.is_empty() {
            chat.push(0xab);
        }
        let sealed_len = if cursor.take_bool() { 1_204 } else { 115 };
        let sealed = vec![cursor.take_u8(); sealed_len];
        let bundle = if cursor.take_bool() {
            let mut inline = cursor.take_bytes(1024);
            if inline.is_empty() {
                inline.push(0x09);
            }
            DeliveredBundle::Inline(inline)
        } else {
            let count = (cursor.take_u8() as usize % 4) + 1;
            let servers = (0..count)
                .map(|i| format!("https://blossom-{i}.example/"))
                .collect();
            DeliveredBundle::Blossom(servers)
        };
        let delivery = HistoryDelivery {
            from: cursor.take_exact::<32>(),
            to: cursor.take_exact::<32>(),
            chat,
            sealed,
            bundle,
        };
        let encoded = delivery.encode();
        assert!(encoded.len() <= MAX_HISTORY_DELIVERY_CONTENT_BYTES);
        assert_eq!(
            HistoryDelivery::decode(&encoded).expect("structured HistoryDelivery decodes"),
            delivery
        );

        let mutated = match cursor.take_u8() % 4 {
            0 => encoded.replacen(r#""v":1"#, r#""v":2"#, 1),
            1 => encoded.replacen('{', "{ ", 1),
            2 => encoded.replacen('}', r#","extra":1}"#, 1),
            _ => format!(
                "{encoded}{}",
                " ".repeat(MAX_HISTORY_DELIVERY_CONTENT_BYTES)
            ),
        };
        assert!(
            HistoryDelivery::decode(&mutated).is_err(),
            "mutated HistoryDelivery must fail closed"
        );
    }
    Outcome::StructuredChecked
}
