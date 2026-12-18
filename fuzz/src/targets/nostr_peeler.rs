//! Seam 1 fuzz target: `transport-nostr-peeler` (`NostrTransportEvent`,
//! `NostrMlsPeeler`, `NostrInboxSealer`).

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;

use cgka_traits::engine::{OutboundWelcome, WelcomeMetadata};
use cgka_traits::error::PeelerError;
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::ingest::{PeeledContent, PqWelcomeProvenance};
use cgka_traits::peeler::{InboxSealer, TransportPeeler};
use cgka_traits::ratchet_tree_reference::{RatchetTreeLocator, RatchetTreeReference};
use cgka_traits::transport::{EncryptedPayload, Timestamp, TransportEnvelope};
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};
use cgka_traits::{EntropySource, TransportEndpoint, WallClock};
use nostr::prelude::{
    EventBuilder, FinalizeUnsignedEvent, Keys, Kind, SecretKey, Tag, Timestamp as NostrTimestamp,
};
use tokio::runtime::{Builder, Runtime};
use transport_nostr_peeler::{
    DEFAULT_EXPORTER_LABEL, KIND_MARMOT_GROUP_MESSAGE, KIND_MARMOT_PQ_WELCOME_RUMOR,
    KIND_MARMOT_WELCOME_RUMOR, KIND_NIP59_GIFT_WRAP, NostrInboxSealer, NostrMlsPeeler,
    NostrTransportEvent, gift_wrap_rumor, sealed_welcome_event_len,
};

use super::pq_welcome::{WRAP_SLOTS, retained_wrap_key_source, wrap_target};
use crate::MAX_INPUT_BYTES;
use crate::cursor::BoundedCursor;
use crate::json_bounds::validate_default_json_bounds;

const SENDER_SECRET: [u8; 32] = [0x21; 32];
const RECEIVER_SECRET: [u8; 32] = [0x42; 32];
const EPHEMERAL_ENTROPY: [u8; 32] = [0x63; 32];
const GROUP_KEY: [u8; 32] = [0x84; 32];
const FIXED_TIMESTAMP: Timestamp = Timestamp(1_700_000_000);

thread_local! {
    static PEELER_RT: RefCell<Runtime> = RefCell::new(
        Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("build current-thread runtime without network io"),
    );
}

struct FixedClock(Timestamp);

impl WallClock for FixedClock {
    fn now(&self) -> Timestamp {
        self.0
    }

    fn now_ms(&self) -> u64 {
        self.0.0.saturating_mul(1_000)
    }
}

struct DeterministicEntropy {
    seed: [u8; 32],
}

impl EntropySource for DeterministicEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) {
        for (idx, slot) in dest.iter_mut().enumerate() {
            *slot = self.seed[idx % self.seed.len()].wrapping_add(idx as u8);
        }
    }
}

fn fixed_keys(raw: [u8; 32]) -> Keys {
    let secret = SecretKey::from_slice(&raw).expect("valid fixed secp256k1 secret key");
    Keys::new(secret)
}

fn fixed_group_context(route_id: [u8; 32]) -> GroupContextSnapshot {
    let mut secrets = HashMap::new();
    secrets.insert(DEFAULT_EXPORTER_LABEL.to_owned(), GROUP_KEY.to_vec());
    GroupContextSnapshot::new(EpochId(3), secrets, Some(route_id.to_vec()))
}

fn bounded_peeler() -> NostrMlsPeeler {
    NostrMlsPeeler::new(
        Arc::new(DeterministicEntropy {
            seed: EPHEMERAL_ENTROPY,
        }),
        Arc::new(FixedClock(FIXED_TIMESTAMP)),
    )
}

/// Bounded entrypoint for Seam 1 (`transport-nostr-peeler`).
///
/// Bit 7 of the selector byte routes to the PQ `kind 442` (`pq_wrap: Some(...)`)
/// inbox-sealer arm while keeping `(selector & 0x7f) % 4` intact for modes 0..=3
/// so existing corpora and regressions retain their exact routing.
pub fn fuzz_nostr_peeler(raw: &[u8]) {
    let mut cursor = BoundedCursor::new(&raw[..raw.len().min(MAX_INPUT_BYTES)]);
    let selector = cursor.take_u8();
    if (selector & 0x80) != 0 {
        fuzz_pq_inbox_sealer(&mut cursor);
        return;
    }
    match (selector & 0x7f) % 4 {
        0 => fuzz_raw_event_json(&cursor),
        1 => fuzz_structured_event_and_duplicate_tags(&mut cursor),
        2 => fuzz_group_peeler_roundtrip_and_tampering(&mut cursor),
        _ => fuzz_inbox_sealer(&mut cursor),
    }
}

fn fuzz_raw_event_json(cursor: &BoundedCursor<'_>) {
    let _ = fuzz_raw_event_json_bytes(cursor.rest());
}

/// Check structural raw-JSON bounds (`<= MAX_INPUT_BYTES`, nesting depth
/// `<= MAX_NESTING_DEPTH`, collection elements `<= MAX_COLLECTION_ELEMENTS`)
/// before invoking `serde_json::from_slice::<NostrTransportEvent>`. Returns
/// `false` if the structural bound check rejected `raw_json`.
pub fn fuzz_raw_event_json_bytes(raw_json: &[u8]) -> bool {
    if validate_default_json_bounds(raw_json).is_err() {
        return false;
    }
    let Ok(event) = serde_json::from_slice::<NostrTransportEvent>(raw_json) else {
        return true;
    };

    let _ = event.computed_id();
    for tag_name in ["h", "p", "e", "relays", "expiration"] {
        let matches = event
            .tags
            .iter()
            .filter(|tag| tag.first().is_some_and(|name| name == tag_name))
            .count();
        let single = event.single_tag_value(tag_name);
        if matches >= 2 {
            assert!(
                single.is_err(),
                "duplicate single-valued tag '{tag_name}' must fail closed"
            );
        }
    }

    if event.sig.is_none() {
        assert!(
            event.to_verified_nostr_event().is_err(),
            "unsigned NostrTransportEvent must fail signature verification"
        );
    } else {
        let _ = event.to_verified_nostr_event();
    }

    if let Ok(msg) = event.to_transport_message() {
        let round = NostrTransportEvent::from_transport_message(&msg)
            .expect("serialized TransportMessage payload decodes back to NostrTransportEvent");
        assert_eq!(round.kind, event.kind);
        let peeler = bounded_peeler();
        if let Ok(prepared) = peeler.prepare_group_message(&msg) {
            let route_id = match &msg.envelope {
                TransportEnvelope::GroupMessage { transport_group_id } => {
                    transport_group_id.clone()
                }
                TransportEnvelope::Welcome { .. } => panic!("kind-445 must use GroupMessage"),
            };
            let mut secrets = HashMap::new();
            secrets.insert(DEFAULT_EXPORTER_LABEL.to_owned(), GROUP_KEY.to_vec());
            let ctx = GroupContextSnapshot::new(EpochId(1), secrets, Some(route_id));
            let _ = peeler.peel_group_message(&prepared, &ctx);
        }
    }
    true
}

fn fuzz_structured_event_and_duplicate_tags(cursor: &mut BoundedCursor<'_>) {
    let use_welcome_kind = cursor.take_bool();
    let kind = match cursor.take_u8() % 4 {
        0 => KIND_MARMOT_GROUP_MESSAGE,
        1 => KIND_NIP59_GIFT_WRAP,
        2 if use_welcome_kind => u64::from(KIND_MARMOT_WELCOME_RUMOR),
        _ => u64::from(cursor.take_u16()),
    };

    let tag_count = cursor.take_collection_len(8);
    let mut tags = Vec::with_capacity(tag_count);
    for _ in 0..tag_count {
        let name = match cursor.take_u8() % 6 {
            0 => "h".to_owned(),
            1 => "p".to_owned(),
            2 => "e".to_owned(),
            3 => "relays".to_owned(),
            4 => "expiration".to_owned(),
            _ => cursor.take_string(12),
        };
        let mut tag = vec![name];
        let argc = cursor.take_collection_len(4);
        for _ in 0..argc {
            let val = if cursor.take_bool() {
                cursor.take_maybe_hex(32)
            } else {
                cursor.take_string(96)
            };
            tag.push(val);
        }
        tags.push(tag);
    }

    let pubkey = fixed_keys(SENDER_SECRET).public_key().to_hex();
    let content = cursor.take_string(256);
    let created_at = FIXED_TIMESTAMP.0.wrapping_add(u64::from(cursor.take_u16()));
    let mut event = if cursor.take_bool() {
        NostrTransportEvent::new_unsigned_at(pubkey, kind, tags, content, created_at)
    } else {
        NostrTransportEvent {
            id: cursor.take_maybe_hex(32),
            pubkey,
            created_at,
            kind,
            tags,
            content,
            sig: if cursor.take_bool() {
                Some(cursor.take_maybe_hex(64))
            } else {
                None
            },
        }
    };

    // Exercise single_tag_value invariant across arbitrary tag mixes.
    for tag_name in ["h", "p", "e", "relays", "expiration"] {
        let count = event
            .tags
            .iter()
            .filter(|t| t.first().is_some_and(|n| n == tag_name))
            .count();
        if count != 1 {
            assert!(
                event.single_tag_value(tag_name).is_err(),
                "single_tag_value({tag_name}) must fail closed when tag count is {count}"
            );
        }
    }

    // Explicitly check duplicate single-valued tags on kind-445 / kind-1059 never
    // become first-wins or last-wins.
    if event.kind == KIND_MARMOT_GROUP_MESSAGE
        && event
            .tags
            .iter()
            .filter(|t| t.first().is_some_and(|n| n == "h"))
            .count()
            > 1
    {
        assert!(event.to_transport_message().is_err());
    }
    if event.kind == KIND_NIP59_GIFT_WRAP
        && event
            .tags
            .iter()
            .filter(|t| t.first().is_some_and(|n| n == "p"))
            .count()
            > 1
    {
        assert!(event.to_transport_message().is_err());
    }

    // Mutate into guaranteed duplicate-h kind-445 and assert rejection.
    if cursor.take_bool() {
        let route_hex = hex::encode([0xaa_u8; 32]);
        event.kind = KIND_MARMOT_GROUP_MESSAGE;
        event.tags = vec![
            vec!["h".to_owned(), route_hex.clone()],
            vec!["h".to_owned(), route_hex],
        ];
        event.id = event.computed_id();
        assert!(event.to_transport_message().is_err());
    }
    assert!(
        NostrTransportEvent { sig: None, ..event }
            .to_verified_nostr_event()
            .is_err()
    );
}

fn fuzz_group_peeler_roundtrip_and_tampering(cursor: &mut BoundedCursor<'_>) {
    let route_id = cursor.take_exact::<32>();
    let payload_bytes = cursor.take_bytes(16 * 1024);
    let peeler = bounded_peeler();
    let ctx = fixed_group_context(route_id);

    // Non-empty AAD must fail closed.
    assert!(
        peeler
            .wrap_group_message(
                &EncryptedPayload {
                    ciphertext: b"x".to_vec(),
                    aad: vec![1],
                },
                &ctx,
            )
            .is_err()
    );

    let wrapped = peeler
        .wrap_group_message(
            &EncryptedPayload {
                ciphertext: payload_bytes.clone(),
                aad: Vec::new(),
            },
            &ctx,
        )
        .expect("wrap_group_message with valid 32-byte key succeeds");

    let prepared = peeler
        .prepare_group_message(&wrapped)
        .expect("wrapped kind-445 message prepares cleanly");
    let peeled = peeler
        .peel_group_message(&prepared, &ctx)
        .expect("peel_group_message recovers plaintext payload");

    assert_eq!(peeled.group_id, Some(GroupId::new(route_id.to_vec())));
    assert_eq!(
        peeled.content,
        PeeledContent::MlsMessage {
            bytes: payload_bytes,
        }
    );

    // Tamper envelope / event id / content and assert fail closed.
    let mut tampered_msg = wrapped.clone();
    match cursor.take_u8() % 4 {
        0 => {
            tampered_msg.envelope = TransportEnvelope::GroupMessage {
                transport_group_id: vec![route_id[0] ^ 0xff; 32],
            };
            assert!(peeler.prepare_group_message(&tampered_msg).is_err());
        }
        1 => {
            if let Ok(mut dto) = NostrTransportEvent::from_transport_message(&tampered_msg) {
                dto.tags
                    .push(vec!["h".to_owned(), hex::encode([route_id[0] ^ 1; 32])]);
                dto.id = dto.computed_id();
                if let Ok(payload) = serde_json::to_vec(&dto) {
                    tampered_msg.payload = payload;
                    assert!(peeler.prepare_group_message(&tampered_msg).is_err());
                }
            }
        }
        2 => {
            if let Ok(mut dto) = NostrTransportEvent::from_transport_message(&tampered_msg) {
                let mut bytes = dto.content.into_bytes();
                if let Some(first) = bytes.first_mut() {
                    *first = if *first == b'A' { b'B' } else { b'A' };
                }
                dto.content = String::from_utf8_lossy(&bytes).into_owned();
                dto.id = dto.computed_id();
                if let Ok(payload) = serde_json::to_vec(&dto) {
                    tampered_msg.payload = payload;
                    if let Ok(prep) = peeler.prepare_group_message(&tampered_msg) {
                        assert!(peeler.peel_group_message(&prep, &ctx).is_err());
                    }
                }
            }
        }
        _ => {
            tampered_msg.id = MessageId::new([0xff; 32]);
            assert!(peeler.prepare_group_message(&tampered_msg).is_err());
        }
    }
}

fn fuzz_inbox_sealer(cursor: &mut BoundedCursor<'_>) {
    let sender = fixed_keys(SENDER_SECRET);
    let receiver = fixed_keys(RECEIVER_SECRET);
    let clock = Arc::new(FixedClock(FIXED_TIMESTAMP));
    let sender_sealer = NostrInboxSealer::new(Arc::new(sender.clone()), clock.clone());
    let receiver_sealer = NostrInboxSealer::new(Arc::new(receiver.clone()), clock);

    let welcome_len = cursor.take_len(4096).max(1);
    let mut welcome_bytes = cursor.take_bytes(welcome_len);
    if welcome_bytes.is_empty() {
        welcome_bytes.push(0x42);
    }

    let kp_id = cursor.take_exact::<32>();
    let use_valid_relays = !cursor.take_u8().is_multiple_of(3);
    let relays = if use_valid_relays {
        let count = cursor.take_collection_len(4).max(1);
        (0..count)
            .map(|idx| TransportEndpoint(format!("wss://relay-{idx}.example")))
            .collect()
    } else {
        let count = cursor.take_collection_len(20);
        (0..count)
            .map(|_| TransportEndpoint(cursor.take_string(64)))
            .collect()
    };

    let outbound = OutboundWelcome {
        local_id: MessageId::new([0x07; 32]),
        recipient: MemberId::new(receiver.public_key().to_bytes().to_vec()),
        payload: EncryptedPayload {
            ciphertext: welcome_bytes.clone(),
            aad: Vec::new(),
        },
        metadata: Some(WelcomeMetadata {
            key_package_event_id: MessageId::new(kp_id.to_vec()),
            key_package_ref: None,
            relays,
            ratchet_tree_reference: None,
            pq_wrap: None,
        }),
    };

    PEELER_RT.with(|rt| {
        let rt = rt.borrow();
        rt.block_on(async {
            match sender_sealer.seal_welcome(&outbound).await {
                Ok(sealed) => {
                    assert_eq!(sealed.payload.len(), sealed_welcome_event_len(&outbound));
                    let (peeled, prov) = receiver_sealer
                        .unseal_with_provenance(&sealed)
                        .await
                        .expect("valid sealed welcome unseals cleanly");
                    assert_eq!(
                        peeled.content,
                        PeeledContent::Welcome {
                            created_at: Some(FIXED_TIMESTAMP),
                            bytes: welcome_bytes,
                            key_package_event_id: Some(MessageId::new(kp_id.to_vec())),
                            ratchet_tree_reference: None,
                            key_package_ref: None,
                            pq_welcome: None,
                        }
                    );
                    assert!(prov.is_some());
                    // Wrong recipient sealer must fail closed.
                    assert!(sender_sealer.open_account_gift_wrap(&sealed).await.is_err());
                }
                Err(_) => {
                    // Invalid relay configurations must fail closed cleanly without panic.
                }
            }

            // Adversarial inner Welcome rumor with duplicate `e` or `relays` tags.
            let mut rumor_tags = vec![
                Tag::custom("e", [hex::encode(kp_id)]),
                Tag::custom("relays", ["wss://relay.example"]),
            ];
            match cursor.take_u8() % 3 {
                0 => rumor_tags.push(Tag::custom("e", [hex::encode(kp_id)])),
                1 => rumor_tags.push(Tag::custom("relays", ["wss://other.example"])),
                _ => rumor_tags.push(Tag::custom("relays", ["not-a-relay"])),
            }
            let rumor = EventBuilder::new(
                Kind::Custom(KIND_MARMOT_WELCOME_RUMOR),
                cursor.take_string(64),
            )
            .tags(rumor_tags)
            .custom_created_at(NostrTimestamp::from_secs(FIXED_TIMESTAMP.0))
            .finalize_unsigned(sender.public_key());
            if let Ok(wrap) = gift_wrap_rumor(Arc::new(sender), receiver.public_key(), rumor).await
                && let Ok(dto) = NostrTransportEvent::from_nostr_event(&wrap)
                && let Ok(msg) = dto.to_transport_message()
            {
                assert!(
                    receiver_sealer.unseal_with_provenance(&msg).await.is_err(),
                    "malformed or duplicate-tagged Welcome rumor must fail closed"
                );
            }
        });
    });
}

fn fuzz_pq_inbox_sealer(cursor: &mut BoundedCursor<'_>) {
    let sender = fixed_keys(SENDER_SECRET);
    let receiver = fixed_keys(RECEIVER_SECRET);
    let clock = Arc::new(FixedClock(FIXED_TIMESTAMP));
    let sender_sealer = NostrInboxSealer::new(Arc::new(sender.clone()), clock.clone());
    let receiver_sealer = NostrInboxSealer::new(Arc::new(receiver.clone()), clock)
        .with_welcome_wrap_key_source(retained_wrap_key_source());

    let slot = WRAP_SLOTS[usize::from(cursor.take_u8()) % WRAP_SLOTS.len()];
    let target = wrap_target(slot);

    let welcome_len = cursor.take_len(4096).max(1);
    let mut welcome_bytes = cursor.take_bytes(welcome_len);
    if welcome_bytes.is_empty() {
        welcome_bytes.push(0x42);
    }

    let ratchet_tree = cursor.take_bool().then(|| {
        let blob_sha256 = cursor.take_exact::<32>();
        let valid_locator = cursor.take_bool();
        let locators = if valid_locator {
            vec![
                RatchetTreeLocator::canonical_blossom_v1("https://blossom.example", &blob_sha256)
                    .expect("canonical blossom locator"),
            ]
        } else {
            vec![RatchetTreeLocator {
                kind: cursor.take_string(32),
                value: cursor.take_string(96),
            }]
        };
        RatchetTreeReference {
            version: if valid_locator {
                1
            } else {
                cursor.take_u8() % 3
            },
            blob_sha256,
            blob_size: u32::from_be_bytes(cursor.take_exact::<4>()).max(1),
            available_until: FIXED_TIMESTAMP.0 + 3_600,
            locators,
        }
    });

    let outbound = OutboundWelcome {
        local_id: MessageId::new([0x09; 32]),
        recipient: MemberId::new(receiver.public_key().to_bytes().to_vec()),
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

    PEELER_RT.with(|rt| {
        let rt = rt.borrow();
        rt.block_on(async {
            match sender_sealer.seal_welcome(&outbound).await {
                Ok(sealed) => {
                    assert_eq!(sealed.payload.len(), sealed_welcome_event_len(&outbound));
                    // Wrong recipient sealer must fail closed.
                    assert!(sender_sealer.open_account_gift_wrap(&sealed).await.is_err());
                    let unsealed = receiver_sealer.unseal_with_provenance(&sealed).await;
                    if slot.opens() {
                        let (peeled, prov) =
                            unsealed.expect("valid PQ Welcome sealed to retained key unseals");
                        assert!(prov.is_some());
                        assert_eq!(
                            peeled.content,
                            PeeledContent::Welcome {
                                created_at: None,
                                bytes: welcome_bytes,
                                key_package_event_id: None,
                                ratchet_tree_reference: ratchet_tree,
                                key_package_ref: None,
                                pq_welcome: Some(PqWelcomeProvenance {
                                    delivery_kind: target.delivery_kind,
                                    key_package_ref: target.key_package_ref,
                                }),
                            }
                        );
                    } else {
                        assert!(
                            matches!(unsealed, Err(PeelerError::NotAddressedToThisDevice)),
                            "PQ Welcome sealed to expired or unretained key must fail as NotAddressedToThisDevice"
                        );
                    }
                }
                Err(_) => {
                    // Invalid ratchet-tree references must fail closed without panicking.
                }
            }

            // Adversarial kind-442 rumor (tagged or non-envelope payload) must fail closed.
            let tags = if cursor.take_bool() {
                vec![Tag::custom("e", [hex::encode([0x55_u8; 32])])]
            } else {
                Vec::new()
            };
            let rumor = EventBuilder::new(
                Kind::Custom(KIND_MARMOT_PQ_WELCOME_RUMOR),
                cursor.take_string(128),
            )
            .tags(tags)
            .custom_created_at(NostrTimestamp::from_secs(FIXED_TIMESTAMP.0))
            .finalize_unsigned(sender.public_key());
            if let Ok(wrap) = gift_wrap_rumor(Arc::new(sender), receiver.public_key(), rumor).await
                && let Ok(dto) = NostrTransportEvent::from_nostr_event(&wrap)
                && let Ok(msg) = dto.to_transport_message()
            {
                assert!(
                    receiver_sealer.unseal_with_provenance(&msg).await.is_err(),
                    "malformed or tagged kind-442 PQ Welcome rumor must fail closed"
                );
            }
        });
    });
}
