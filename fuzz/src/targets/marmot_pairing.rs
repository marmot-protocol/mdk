//! Seam 10 fuzz target: `marmot-pairing` message parser
//! (`PairingMessage::from_content` across kinds `452..=456` and invalid kinds).
//!
//! Pairing messages arrive as untrusted inner app events during device linking.
//! Every kind (`452` Request, `453` Answer, `454` Reveal, `455` Confirm,
//! `456` Cancel) enforces strict JSON membership, exact lowercase hex widths,
//! widened PQ signature-key bounds (`<= 4,096` bytes), and the `10 KiB`
//! `MAX_CONTENT_LEN` ceiling. Modes:
//!
//! - 0: raw `(kind, bytes)` with structural JSON bounds check before decode.
//! - 1: structured valid pairing messages across all 5 kinds (including PQ
//!   ML-DSA-44/max signature keys in `Confirm`), verified for canonical round
//!   trip and then mutated to assert fail-closed rejection.
//! - 2: boundary-length and invalid-kind probing around `MAX_CONTENT_LEN`
//!   (`10,240` bytes) and `PAIRING_KINDS` (`452..=456`).

use cgka_traits::GroupId;
use marmot_pairing::{
    AccountKey, CancelReason, ConfirmSender, ExchangeKey, GROUP_ID_MAX_LEN,
    KEY_PACKAGE_REF_MAX_LEN, KIND_PAIRING_ANSWER, KIND_PAIRING_CANCEL, KIND_PAIRING_CONFIRM,
    KIND_PAIRING_REQUEST, KIND_PAIRING_REVEAL, KeyPackageEventId, KeyPackageRef, MAX_CONTENT_LEN,
    PAIRING_KINDS, PairingAnswer, PairingCancel, PairingConfirm, PairingMessage,
    PairingMessageError, PairingRequest, PairingReveal, SIGNATURE_KEY_MAX_LEN, SessionId,
    SignatureKey, SlotId,
};

use crate::MAX_INPUT_BYTES;
use crate::cursor::BoundedCursor;
use crate::json_bounds::validate_default_json_bounds;

/// Branch reached by one `marmot_pairing` input so corpus replay can pin seeds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Decoded a valid pairing message and verified round trip.
    Admitted,
    /// Rejected by pre-parse structural JSON depth/collection bounds.
    BoundsRejected,
    /// Rejected as an unknown pairing kind.
    UnknownKind,
    /// Rejected for exceeding `MAX_CONTENT_LEN`.
    TooLarge,
    /// Rejected for carrying an unsupported protocol version `v != 1`.
    UnsupportedVersion,
    /// Rejected as malformed content or invalid field encoding.
    Malformed,
    /// Mode-1 structured round-trip and fail-closed mutation check completed.
    StructuredChecked,
}

/// Bounded entrypoint for Seam 10 (`marmot-pairing`).
pub fn fuzz_marmot_pairing(raw: &[u8]) {
    let _ = marmot_pairing_outcome(raw);
}

/// Runs one input and reports the branch reached while asserting every
/// pairing-message parser invariant.
pub fn marmot_pairing_outcome(raw: &[u8]) -> Outcome {
    let mut cursor = BoundedCursor::new(&raw[..raw.len().min(MAX_INPUT_BYTES)]);
    match cursor.take_u8() % 3 {
        0 => {
            let kind = pick_kind(&mut cursor);
            fuzz_raw_pairing_bytes(kind, cursor.rest())
        }
        1 => fuzz_structured_pairing(&mut cursor),
        _ => fuzz_boundary_pairing(&mut cursor),
    }
}

/// Check structural raw-JSON bounds (`<= MAX_INPUT_BYTES`, nesting depth
/// `<= MAX_NESTING_DEPTH`, collection elements `<= MAX_COLLECTION_ELEMENTS`)
/// before invoking `PairingMessage::from_content`. Returns `false` if the
/// structural bound check rejected `raw_json`.
pub fn fuzz_raw_pairing_json_bytes(kind: u16, raw_json: &[u8]) -> bool {
    fuzz_raw_pairing_bytes(kind, raw_json) != Outcome::BoundsRejected
}

fn pick_kind(cursor: &mut BoundedCursor<'_>) -> u16 {
    match cursor.take_u8() % 8 {
        0 => KIND_PAIRING_REQUEST,
        1 => KIND_PAIRING_ANSWER,
        2 => KIND_PAIRING_REVEAL,
        3 => KIND_PAIRING_CONFIRM,
        4 => KIND_PAIRING_CANCEL,
        5 => KIND_PAIRING_REQUEST - 1,
        6 => KIND_PAIRING_CANCEL + 1,
        _ => cursor.take_u16(),
    }
}

fn fuzz_raw_pairing_bytes(kind: u16, raw: &[u8]) -> Outcome {
    if !PAIRING_KINDS.contains(&kind) {
        let content = String::from_utf8_lossy(raw);
        assert_eq!(
            PairingMessage::from_content(kind, &content),
            Err(PairingMessageError::UnknownKind),
            "non-pairing kind must fail as UnknownKind"
        );
        return Outcome::UnknownKind;
    }
    if raw.len() > MAX_CONTENT_LEN {
        let content = String::from_utf8_lossy(raw);
        assert_eq!(
            PairingMessage::from_content(kind, &content),
            Err(PairingMessageError::TooLarge),
            "pairing content over MAX_CONTENT_LEN must fail as TooLarge"
        );
        return Outcome::TooLarge;
    }
    if validate_default_json_bounds(raw).is_err() {
        return Outcome::BoundsRejected;
    }
    let content = String::from_utf8_lossy(raw);
    if content.len() > MAX_CONTENT_LEN {
        assert_eq!(
            PairingMessage::from_content(kind, &content),
            Err(PairingMessageError::TooLarge),
            "UTF-8 lossy expansion over MAX_CONTENT_LEN must fail as TooLarge"
        );
        return Outcome::TooLarge;
    }
    match PairingMessage::from_content(kind, &content) {
        Ok(msg) => {
            assert_eq!(msg.kind(), kind);
            let reencoded = msg.to_content();
            assert!(reencoded.len() <= MAX_CONTENT_LEN);
            assert_eq!(
                PairingMessage::from_content(kind, &reencoded),
                Ok(msg.clone()),
                "admitted pairing message must round-trip cleanly"
            );
            // Content of one pairing kind must never parse as another kind.
            for other_kind in PAIRING_KINDS {
                if other_kind != kind {
                    assert_eq!(
                        PairingMessage::from_content(other_kind, &reencoded),
                        Err(PairingMessageError::Malformed),
                        "pairing content must be rejected under a different pairing kind"
                    );
                }
            }
            if let PairingMessage::Request(ref req) = msg {
                let _ = req.binding(AccountKey::new([0x11; 32]));
            }
            Outcome::Admitted
        }
        Err(PairingMessageError::UnknownKind) => Outcome::UnknownKind,
        Err(PairingMessageError::TooLarge) => Outcome::TooLarge,
        Err(PairingMessageError::UnsupportedVersion) => Outcome::UnsupportedVersion,
        Err(PairingMessageError::Malformed) => Outcome::Malformed,
    }
}

fn fuzz_structured_pairing(cursor: &mut BoundedCursor<'_>) -> Outcome {
    let session_id = SessionId::new(cursor.take_exact::<32>());
    let message = match cursor.take_u8() % 6 {
        0 => {
            let ref_len = cursor.take_len(KEY_PACKAGE_REF_MAX_LEN).max(1);
            let mut ref_bytes = cursor.take_bytes(ref_len);
            if ref_bytes.is_empty() {
                ref_bytes.push(0x01);
            }
            PairingMessage::Request(PairingRequest {
                session_id,
                key_package_event_id: KeyPackageEventId::new(cursor.take_exact::<32>()),
                key_package_ref: KeyPackageRef::new(ref_bytes).expect("bounded non-empty kp ref"),
                commitment: cursor.take_exact::<32>(),
            })
        }
        1 => PairingMessage::Answer(PairingAnswer {
            session_id,
            slot: SlotId::new(cursor.take_exact::<32>()),
            key: ExchangeKey::new(cursor.take_exact::<32>()),
        }),
        2 => PairingMessage::Reveal(PairingReveal {
            session_id,
            answer_slot: SlotId::new(cursor.take_exact::<32>()),
            key: ExchangeKey::new(cursor.take_exact::<32>()),
        }),
        3 => PairingMessage::Confirm(PairingConfirm {
            session_id,
            sender: ConfirmSender::NewDevice,
            mac: cursor.take_exact::<32>(),
        }),
        4 => {
            let gid_len = cursor.take_len(GROUP_ID_MAX_LEN).max(1);
            let mut gid_bytes = cursor.take_bytes(gid_len);
            if gid_bytes.is_empty() {
                gid_bytes.push(0x42);
            }
            // Exercise classical (32B), ML-DSA-44 (1312B), ML-DSA-87 (2592B), and max (4096B) keys.
            let sig_len = match cursor.take_u8() % 5 {
                0 => 32,
                1 => 1_312,
                2 => 2_592,
                3 => SIGNATURE_KEY_MAX_LEN,
                _ => cursor.take_len(SIGNATURE_KEY_MAX_LEN).max(1),
            };
            let fill = cursor.take_u8();
            let sig_key =
                SignatureKey::new(vec![fill; sig_len]).expect("bounded non-empty signature key");
            PairingMessage::Confirm(PairingConfirm {
                session_id,
                sender: ConfirmSender::ExistingDevice {
                    device_group_id: GroupId::new(gid_bytes),
                    signature_key: sig_key,
                },
                mac: cursor.take_exact::<32>(),
            })
        }
        _ => {
            let reason = match cursor.take_u8() % 10 {
                0 => CancelReason::User,
                1 => CancelReason::Timeout,
                2 => CancelReason::MismatchedCommitment,
                3 => CancelReason::MismatchedCode,
                4 => CancelReason::MismatchedConfirm,
                5 => CancelReason::UnexpectedMessage,
                6 => CancelReason::CompetingRequests,
                7 => CancelReason::RateLimited,
                8 => CancelReason::CannotLink,
                _ => {
                    // Fixed `"custom_"` prefix guarantees the token never
                    // collides with any known `CancelReason` variant name
                    // (which would decode as that variant rather than `Other`).
                    let suffix_len = (cursor.take_u8() as usize % 25) + 1;
                    let mut token = String::with_capacity(7 + suffix_len);
                    token.push_str("custom_");
                    for _ in 0..suffix_len {
                        let idx = cursor.take_u8() % 37;
                        token.push(match idx {
                            0..=25 => (b'a' + idx) as char,
                            26..=35 => (b'0' + (idx - 26)) as char,
                            _ => '_',
                        });
                    }
                    CancelReason::Other(token)
                }
            };
            PairingMessage::Cancel(PairingCancel { session_id, reason })
        }
    };

    let kind = message.kind();
    let encoded = message.to_content();
    assert!(encoded.len() <= MAX_CONTENT_LEN);
    assert_eq!(
        PairingMessage::from_content(kind, &encoded),
        Ok(message.clone()),
        "structured pairing message must round-trip"
    );

    // Apply one deterministic adversarial mutation and verify fail-closed behavior.
    match cursor.take_u8() % 6 {
        0 => {
            let bad_ver = encoded.replacen(r#""v":1"#, r#""v":2"#, 1);
            assert_eq!(
                PairingMessage::from_content(kind, &bad_ver),
                Err(PairingMessageError::UnsupportedVersion)
            );
        }
        1 => {
            let extra = encoded.replacen('{', r#"{"extra":1,"#, 1);
            assert_eq!(
                PairingMessage::from_content(kind, &extra),
                Err(PairingMessageError::Malformed)
            );
        }
        2 => {
            let upper = encoded.replacen(
                &hex::encode(session_id.as_bytes()),
                &hex::encode_upper(session_id.as_bytes()),
                1,
            );
            if upper != encoded {
                assert_eq!(
                    PairingMessage::from_content(kind, &upper),
                    Err(PairingMessageError::Malformed)
                );
            }
        }
        3 => {
            let other = if kind == KIND_PAIRING_CANCEL {
                KIND_PAIRING_REQUEST
            } else {
                kind + 1
            };
            assert_eq!(
                PairingMessage::from_content(other, &encoded),
                Err(PairingMessageError::Malformed)
            );
        }
        4 => {
            let padded = format!("{encoded}{}", " ".repeat(MAX_CONTENT_LEN));
            assert_eq!(
                PairingMessage::from_content(kind, &padded),
                Err(PairingMessageError::TooLarge)
            );
        }
        _ => {
            let truncated = &encoded[..encoded.len().saturating_sub(1)];
            assert_eq!(
                PairingMessage::from_content(kind, truncated),
                Err(PairingMessageError::Malformed)
            );
        }
    }

    Outcome::StructuredChecked
}

fn fuzz_boundary_pairing(cursor: &mut BoundedCursor<'_>) -> Outcome {
    let kind = pick_kind(cursor);
    let force_oversize = cursor.take_bool();
    if force_oversize {
        let mut buf = vec![b' '; MAX_CONTENT_LEN + 1];
        let rest = cursor.rest();
        let copy = rest.len().min(MAX_CONTENT_LEN);
        buf[..copy].copy_from_slice(&rest[..copy]);
        return fuzz_raw_pairing_bytes(kind, &buf);
    }
    fuzz_raw_pairing_bytes(kind, cursor.rest())
}
