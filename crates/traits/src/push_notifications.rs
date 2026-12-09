//! Shared protocol constants and pure canonical binary codecs for
//! `marmot-push-v2` (`0xf2e3`, `PushSignedRecordV2`, `record_digest_v2`, and
//! RFC 9420 §5.1.2 `SignWithLabel` `"MarmotPushRecordV2"`).

use sha2::{Digest, Sha256};

use crate::app_components::{LeafInstanceV1, encode_component_vectors, encode_var_bytes};
use crate::capabilities::{Capability, Feature};

/// Custom MLS extension type (`LeafNode.capabilities.extensions` marker only;
/// carries no extension body and MUST NOT enter `GroupContext`).
pub const PUSH_NOTIFICATIONS_V2_EXTENSION_TYPE: u16 = 0xF2E3;

/// Feature name registered in `FeatureRegistry` for `marmot-push-v2` negotiation.
pub const PUSH_NOTIFICATIONS_V2_FEATURE: Feature = Feature("marmot.feature.push_notifications.v2");

/// Capability advertised in `LeafNode.capabilities.extensions` when `marmot-push-v2`
/// is enabled.
pub const PUSH_NOTIFICATIONS_V2_CAPABILITY: Capability =
    Capability::Extension(PUSH_NOTIFICATIONS_V2_EXTENSION_TYPE);

/// RFC 9420 §5.1.2 `SignWithLabel` short label for `PushSignedRecordV2`.
pub const PUSH_RECORD_V2_SIGN_LABEL: &str = "MarmotPushRecordV2";

/// Full RFC 9420 §5.1.2 prefixed label `b"MLS 1.0 MarmotPushRecordV2"`.
pub const PUSH_RECORD_V2_MLS_SIGN_LABEL: &[u8] = b"MLS 1.0 MarmotPushRecordV2";

/// 28-byte ASCII domain prefix (no null terminator) for `record_digest_v2`.
pub const PUSH_RECORD_DIGEST_V2_DOMAIN: &[u8] = b"marmot-push-record-digest-v2";

/// `MLKEM768-X25519` (`X-Wing`, `draft-ietf-hpke-pq`) HPKE KEM identifier.
pub const PUSH_V2_KEM_ID: u16 = 0x647a;

/// Fixed byte length of one `EncryptedTokenV2`:
/// `kem_id[2] || server_key_id[8] || enc[1120] || ciphertext[1040]`.
pub const PUSH_ENCRYPTED_TOKEN_V2_LEN: usize = 2170;

pub const PUSH_RECORD_V2_MIN_GROUP_ID_LEN: usize = 1;
pub const PUSH_RECORD_V2_MAX_GROUP_ID_LEN: usize = 255;
pub const PUSH_RECORD_V2_MIN_SIG_KEY_LEN: usize = 1;
pub const PUSH_RECORD_V2_MAX_SIG_KEY_LEN: usize = 8192;
pub const PUSH_RECORD_V2_MAX_SIG_LEN: usize = 8192;
pub const PUSH_RECORD_V2_MAX_RELAY_HINT_LEN: usize = 2048;
/// Maximum `owner_ts` JSON integer representable exactly in IEEE-754 (`2^53 - 1`).
pub const PUSH_RECORD_V2_MAX_OWNER_TS: u64 = (1_u64 << 53) - 1;

pub const PUSH_PLATFORM_APNS_BYTE: u8 = 0x01;
pub const PUSH_PLATFORM_FCM_BYTE: u8 = 0x02;

/// Canonical `PushRecordTypeV2` discriminant in `PushSignedRecordV2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PushRecordTypeV2 {
    Token = 1,
    Removal = 2,
}

/// Variant tail of [`PushSignedRecordV2`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PushSignedRecordV2Payload<'a> {
    Token {
        relay_hint: Option<&'a str>,
        encrypted_token: &'a [u8; PUSH_ENCRYPTED_TOKEN_V2_LEN],
    },
    Removal,
}

/// Preimage fields of `PushSignedRecordV2` (Marmot canonical binary profile).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PushSignedRecordV2<'a> {
    pub group_id: &'a [u8],
    /// Raw 32-byte `BasicCredential.identity` (arbitrary 32 bytes; NOT required
    /// to lift to a secp256k1 point).
    pub member_id: [u8; 32],
    pub leaf_index: u32,
    pub leaf_instance_id: LeafInstanceV1,
    /// Raw contents of the leaf's `LeafNode.signature_key` vector (without TLS
    /// length prefix; `encode_push_signed_record_v2` adds the QUIC varint length).
    pub leaf_signature_key: &'a [u8],
    /// `0x01` (apns) or `0x02` (fcm).
    pub platform: u8,
    pub server_pubkey: [u8; 32],
    pub token_fingerprint: [u8; 12],
    pub owner_ts: u64,
    pub payload: PushSignedRecordV2Payload<'a>,
}

impl<'a> PushSignedRecordV2<'a> {
    pub const fn record_type(&self) -> PushRecordTypeV2 {
        match self.payload {
            PushSignedRecordV2Payload::Token { .. } => PushRecordTypeV2::Token,
            PushSignedRecordV2Payload::Removal => PushRecordTypeV2::Removal,
        }
    }
}

/// Canonical binary encoding of `PushSignedRecordV2`.
pub fn encode_push_signed_record_v2(record: &PushSignedRecordV2<'_>) -> Result<Vec<u8>, String> {
    if !(PUSH_RECORD_V2_MIN_GROUP_ID_LEN..=PUSH_RECORD_V2_MAX_GROUP_ID_LEN)
        .contains(&record.group_id.len())
    {
        return Err("PushSignedRecordV2 group_id length out of bounds (1..=255)".to_owned());
    }
    if !(PUSH_RECORD_V2_MIN_SIG_KEY_LEN..=PUSH_RECORD_V2_MAX_SIG_KEY_LEN)
        .contains(&record.leaf_signature_key.len())
    {
        return Err(
            "PushSignedRecordV2 leaf_signature_key length out of bounds (1..=8192)".to_owned(),
        );
    }
    if !matches!(
        record.platform,
        PUSH_PLATFORM_APNS_BYTE | PUSH_PLATFORM_FCM_BYTE
    ) {
        return Err("PushSignedRecordV2 platform byte must be 0x01 or 0x02".to_owned());
    }
    if record.owner_ts > PUSH_RECORD_V2_MAX_OWNER_TS {
        return Err("PushSignedRecordV2 owner_ts exceeds 2^53 - 1".to_owned());
    }

    let (relay_bytes, encrypted_token): (&[u8], Option<&[u8; PUSH_ENCRYPTED_TOKEN_V2_LEN]>) =
        match record.payload {
            PushSignedRecordV2Payload::Token {
                relay_hint,
                encrypted_token,
            } => {
                // `features/push-notifications.md`: exact raw UTF-8 bytes when
                // present and non-whitespace-only (no Unicode normalization or
                // trimming); empty (0 bytes) when absent or whitespace-only.
                let bytes = match relay_hint {
                    Some(hint) => {
                        if hint.len() > PUSH_RECORD_V2_MAX_RELAY_HINT_LEN {
                            return Err(
                                "PushSignedRecordV2 relay_hint exceeds 2048 bytes".to_owned()
                            );
                        }
                        if hint.trim().is_empty() {
                            &[]
                        } else {
                            hint.as_bytes()
                        }
                    }
                    None => &[],
                };
                (bytes, Some(encrypted_token))
            }
            PushSignedRecordV2Payload::Removal => (&[], None),
        };

    let mut out = Vec::with_capacity(
        128 + record.group_id.len()
            + record.leaf_signature_key.len()
            + relay_bytes.len()
            + encrypted_token.map_or(0, |t| t.len() + 4),
    );
    out.push(record.record_type() as u8);
    encode_var_bytes(record.group_id, &mut out);
    out.extend_from_slice(&record.member_id);
    out.extend_from_slice(&record.leaf_index.to_be_bytes());
    out.extend_from_slice(record.leaf_instance_id.as_bytes());
    encode_var_bytes(record.leaf_signature_key, &mut out);
    out.push(record.platform);
    out.extend_from_slice(&record.server_pubkey);
    out.extend_from_slice(&record.token_fingerprint);
    out.extend_from_slice(&record.owner_ts.to_be_bytes());
    if let Some(token) = encrypted_token {
        encode_var_bytes(relay_bytes, &mut out);
        out.extend_from_slice(token);
    }
    Ok(out)
}

/// RFC 9420 §5.1.2 `SignContent` signed via `SignWithLabel("MarmotPushRecordV2", ...)`.
pub fn push_record_v2_sign_content(record: &PushSignedRecordV2<'_>) -> Result<Vec<u8>, String> {
    let encoded = encode_push_signed_record_v2(record)?;
    Ok(encode_component_vectors(&[
        PUSH_RECORD_V2_MLS_SIGN_LABEL,
        &encoded,
    ]))
}

/// Canonical `record_digest_v2 = SHA-256("marmot-push-record-digest-v2" || canonical_encode(PushSignedRecordV2))`.
pub fn record_digest_v2(record: &PushSignedRecordV2<'_>) -> Result<[u8; 32], String> {
    let encoded = encode_push_signed_record_v2(record)?;
    let mut hasher = Sha256::new();
    hasher.update(PUSH_RECORD_DIGEST_V2_DOMAIN);
    hasher.update(&encoded);
    Ok(hasher.finalize().into())
}

/// First 8 bytes of `record_digest_v2`, carried as 12-char padded base64 in
/// `marmot-push-v2` kind 447 `have` arrays.
pub fn push_v2_have_prefix(digest: &[u8; 32]) -> [u8; 8] {
    let mut prefix = [0_u8; 8];
    prefix.copy_from_slice(&digest[..8]);
    prefix
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app_components::decode_leaf_instance_v1;

    #[test]
    fn canonical_removal_vector_matches_spec() {
        let group_id =
            hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .unwrap();
        let member_id: [u8; 32] =
            hex::decode("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9")
                .unwrap()
                .try_into()
                .unwrap();
        let leaf_instance_id = decode_leaf_instance_v1(&[0xaa_u8; 32]).unwrap();
        let leaf_signature_key =
            hex::decode("c6822637c7d310ec57627be00ba259d253749f4aaf644470cffbe53a35f73242")
                .unwrap();
        let server_pubkey: [u8; 32] =
            hex::decode("2f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4")
                .unwrap()
                .try_into()
                .unwrap();
        let token_fingerprint: [u8; 12] = hex::decode("000102030405060708090a0b")
            .unwrap()
            .try_into()
            .unwrap();

        let record = PushSignedRecordV2 {
            group_id: &group_id,
            member_id,
            leaf_index: 3,
            leaf_instance_id,
            leaf_signature_key: &leaf_signature_key,
            platform: PUSH_PLATFORM_APNS_BYTE,
            server_pubkey,
            token_fingerprint,
            owner_ts: 1_700_000_000_000,
            payload: PushSignedRecordV2Payload::Removal,
        };

        let encoded = encode_push_signed_record_v2(&record).unwrap();
        assert_eq!(encoded.len(), 188);
        assert_eq!(
            hex::encode(&encoded),
            concat!(
                "0220000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
                "00000003",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "20c6822637c7d310ec57627be00ba259d253749f4aaf644470cffbe53a35f73242",
                "01",
                "2f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4",
                "000102030405060708090a0b",
                "0000018bcfe56800",
            )
        );

        let digest = record_digest_v2(&record).unwrap();
        assert_eq!(
            hex::encode(digest),
            "593cdb9919ed136f6e57c47487319b1435e0eebf042b98ac6c0a9487f0b51a7b"
        );
        // First 8 bytes: 0x59 0x3c 0xdb 0x99 0x19 0xed 0x13 0x6f == WTzbmRntE28=
        assert_eq!(
            push_v2_have_prefix(&digest),
            [0x59, 0x3c, 0xdb, 0x99, 0x19, 0xed, 0x13, 0x6f]
        );

        let sign_content = push_record_v2_sign_content(&record).unwrap();
        assert_eq!(sign_content.len(), 217);
        assert_eq!(sign_content[0], 0x1a);
        assert_eq!(&sign_content[1..27], b"MLS 1.0 MarmotPushRecordV2");
        assert_eq!(&sign_content[27..29], &[0x40, 0xbc]);
        assert_eq!(&sign_content[29..], encoded.as_slice());
    }

    #[test]
    fn token_record_preserves_raw_relay_hint_allows_non_secp_member_and_checks_bounds() {
        let encrypted_token = [0x42_u8; PUSH_ENCRYPTED_TOKEN_V2_LEN];
        let leaf_instance_id = LeafInstanceV1::new([0x11_u8; 32]).unwrap();
        let base = PushSignedRecordV2 {
            group_id: &[0x01; 16],
            // Non-secp256k1 32-byte identity (all 0xff is outside secp256k1 field order).
            member_id: [0xff; 32],
            leaf_index: 0,
            leaf_instance_id,
            leaf_signature_key: &[0x77; 1952],
            platform: PUSH_PLATFORM_FCM_BYTE,
            server_pubkey: [0x22; 32],
            token_fingerprint: [0x33; 12],
            owner_ts: PUSH_RECORD_V2_MAX_OWNER_TS,
            payload: PushSignedRecordV2Payload::Token {
                relay_hint: Some("  wss://relay.example  "),
                encrypted_token: &encrypted_token,
            },
        };

        let encoded = encode_push_signed_record_v2(&base).unwrap();
        assert_eq!(encoded[0], PushRecordTypeV2::Token as u8);
        // Raw surrounding spaces MUST be preserved without trimming.
        let tail_start =
            encoded.len() - PUSH_ENCRYPTED_TOKEN_V2_LEN - "  wss://relay.example  ".len() - 1;
        assert_eq!(encoded[tail_start], "  wss://relay.example  ".len() as u8);
        assert_eq!(
            &encoded[tail_start + 1..encoded.len() - PUSH_ENCRYPTED_TOKEN_V2_LEN],
            b"  wss://relay.example  "
        );

        // Whitespace-only relay_hint encodes identically to None (`0x00`).
        let none_hint = PushSignedRecordV2 {
            payload: PushSignedRecordV2Payload::Token {
                relay_hint: None,
                encrypted_token: &encrypted_token,
            },
            ..base
        };
        let ws_hint = PushSignedRecordV2 {
            payload: PushSignedRecordV2Payload::Token {
                relay_hint: Some(" \t\n "),
                encrypted_token: &encrypted_token,
            },
            ..base
        };
        assert_eq!(
            encode_push_signed_record_v2(&none_hint).unwrap(),
            encode_push_signed_record_v2(&ws_hint).unwrap()
        );
        let too_long_ws_hint = " ".repeat(PUSH_RECORD_V2_MAX_RELAY_HINT_LEN + 1);
        assert!(
            encode_push_signed_record_v2(&PushSignedRecordV2 {
                payload: PushSignedRecordV2Payload::Token {
                    relay_hint: Some(&too_long_ws_hint),
                    encrypted_token: &encrypted_token,
                },
                ..base
            })
            .is_err(),
            "non-empty relay_hint > 2048 bytes must be rejected even if whitespace"
        );

        // Boundary rejections.
        let too_long_hint = "a".repeat(PUSH_RECORD_V2_MAX_RELAY_HINT_LEN + 1);
        assert!(
            encode_push_signed_record_v2(&PushSignedRecordV2 {
                payload: PushSignedRecordV2Payload::Token {
                    relay_hint: Some(&too_long_hint),
                    encrypted_token: &encrypted_token,
                },
                ..base
            })
            .is_err()
        );
        assert!(
            encode_push_signed_record_v2(&PushSignedRecordV2 {
                group_id: &[],
                ..base
            })
            .is_err()
        );
        assert!(
            encode_push_signed_record_v2(&PushSignedRecordV2 {
                group_id: &[1; 256],
                ..base
            })
            .is_err()
        );
        assert!(
            encode_push_signed_record_v2(&PushSignedRecordV2 {
                leaf_signature_key: &[],
                ..base
            })
            .is_err()
        );
        assert!(
            encode_push_signed_record_v2(&PushSignedRecordV2 {
                leaf_signature_key: &[1; PUSH_RECORD_V2_MAX_SIG_KEY_LEN + 1],
                ..base
            })
            .is_err()
        );
        assert!(
            encode_push_signed_record_v2(&PushSignedRecordV2 {
                platform: 0x03,
                ..base
            })
            .is_err()
        );
        assert!(
            encode_push_signed_record_v2(&PushSignedRecordV2 {
                owner_ts: PUSH_RECORD_V2_MAX_OWNER_TS + 1,
                ..base
            })
            .is_err()
        );
    }
}
