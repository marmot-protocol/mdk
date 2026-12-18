//! Hybrid post-quantum account identity proof v3 (`0x8011`, `marmot.member.account-identity-proof.v3`)
//! types, constants, and canonical binary codecs.
//!
//! Layout and domain constants follow `app-components/account-identity-proof-v3.md`:
//! - Fixed-width `3,836`-byte `AccountIdentityProofV3`: `104`-byte `MarmotAuthorizationProof`
//!   (local `kind 490` BIP-340 Schnorr proof) + `1,312`-byte FIPS 204 `ML-DSA-44` public key
//!   + `2,420`-byte Pure FIPS 204 `ML-DSA-44` signature.
//! - Canonical binary `AccountIdentityProofV3TBS` signed under `ML-DSA-44` with 32-byte
//!   context `ctx = "marmot.account-identity-proof.v3"`.

use super::codec::{decode_var_bytes, encode_var_bytes};
use sha2::{Digest as _, Sha256};

/// Local-only Nostr signing template kind for `marmot.member.account-identity-proof.v3` (`0x8011`).
/// MUST NOT be published to relays.
pub const ACCOUNT_IDENTITY_PROOF_V3_EVENT_KIND: u16 = 490;

/// Domain (`d` tag) for local `kind 490` classical account authorization events.
pub const ACCOUNT_IDENTITY_PROOF_V3_DOMAIN: &str = "marmot.account-identity-proof.v3";

/// Exact NIP-01 `content` string for local `kind 490` classical account authorization events.
pub const ACCOUNT_IDENTITY_PROOF_V3_CONTENT: &str =
    "Authorize this MLS leaf key and post-quantum key for my Marmot account";

/// Pure FIPS 204 `ML-DSA-44` context string (`ctx`, exact 32 ASCII bytes).
pub const ACCOUNT_IDENTITY_PROOF_V3_ML_DSA_CONTEXT: &[u8] = b"marmot.account-identity-proof.v3";

/// Byte length of the common `MarmotAuthorizationProof` classical envelope (`32 + 8 + 64`).
pub const MARMOT_AUTHORIZATION_PROOF_LEN: usize = 104;

/// Byte length of a FIPS 204 `ML-DSA-44` verifying (public) key.
pub const ML_DSA_44_PUBLIC_KEY_LEN: usize = 1312;

/// Byte length of a Pure FIPS 204 `ML-DSA-44` signature.
pub const ML_DSA_44_SIGNATURE_LEN: usize = 2420;

/// Fixed wire length of `AccountIdentityProofV3` (`104 + 1312 + 2420 = 3836`).
pub const ACCOUNT_IDENTITY_PROOF_V3_LEN: usize =
    MARMOT_AUTHORIZATION_PROOF_LEN + ML_DSA_44_PUBLIC_KEY_LEN + ML_DSA_44_SIGNATURE_LEN;

/// Maximum NIP-01 integer `created_at` timestamp (`2^53 - 1`).
pub const ACCOUNT_IDENTITY_PROOF_V3_MAX_TIMESTAMP: u64 = (1_u64 << 53) - 1;

/// Maximum byte length of `AccountIdentityProofV3TBS.mls_signature_key`.
pub const ACCOUNT_IDENTITY_PROOF_V3_MAX_MLS_SIGNATURE_KEY_LEN: usize = 8192;

/// Classical `MarmotAuthorizationProof` envelope shared by v2/v3 proofs (`104` bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarmotAuthorizationProof {
    pub signer_pubkey: [u8; 32],
    pub created_at: u64,
    pub signature: [u8; 64],
}

/// Decoded `0x8011` (`marmot.member.account-identity-proof.v3`) LeafNode payload (`3,836` bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountIdentityProofV3 {
    pub classical_proof: MarmotAuthorizationProof,
    pub pq_pubkey: [u8; ML_DSA_44_PUBLIC_KEY_LEN],
    pub pq_signature: [u8; ML_DSA_44_SIGNATURE_LEN],
}

/// Canonical to-be-signed binary payload signed by `ML-DSA-44` in `AccountIdentityProofV3`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountIdentityProofV3TBS {
    pub signer_pubkey: [u8; 32],
    pub created_at: u64,
    pub ciphersuite: u16,
    pub signature_scheme: u16,
    pub mls_signature_key: Vec<u8>,
    pub pq_pubkey_hash: [u8; 32],
}

/// Compute `pq_pubkey_hash = SHA-256(pq_pubkey)` (`32` bytes).
#[must_use]
pub fn pq_pubkey_hash(pq_pubkey: &[u8; ML_DSA_44_PUBLIC_KEY_LEN]) -> [u8; 32] {
    Sha256::digest(pq_pubkey).into()
}

pub(crate) fn validate_authorization_timestamp(created_at: u64) -> Result<(), String> {
    if !(1..=ACCOUNT_IDENTITY_PROOF_V3_MAX_TIMESTAMP).contains(&created_at) {
        return Err(format!(
            "proof timestamp must be in 1..={ACCOUNT_IDENTITY_PROOF_V3_MAX_TIMESTAMP}"
        ));
    }
    Ok(())
}

/// Encode a canonical 104-byte `MarmotAuthorizationProof`.
pub fn encode_marmot_authorization_proof(
    proof: &MarmotAuthorizationProof,
) -> Result<[u8; MARMOT_AUTHORIZATION_PROOF_LEN], String> {
    validate_authorization_timestamp(proof.created_at)?;
    let mut out = [0_u8; MARMOT_AUTHORIZATION_PROOF_LEN];
    out[..32].copy_from_slice(&proof.signer_pubkey);
    out[32..40].copy_from_slice(&proof.created_at.to_be_bytes());
    out[40..104].copy_from_slice(&proof.signature);
    Ok(out)
}

/// Decode a strict 104-byte `MarmotAuthorizationProof`.
pub fn decode_marmot_authorization_proof(bytes: &[u8]) -> Result<MarmotAuthorizationProof, String> {
    if bytes.len() != MARMOT_AUTHORIZATION_PROOF_LEN {
        return Err(format!(
            "MarmotAuthorizationProof must be exactly {MARMOT_AUTHORIZATION_PROOF_LEN} bytes, got {}",
            bytes.len()
        ));
    }
    let mut signer_pubkey = [0_u8; 32];
    signer_pubkey.copy_from_slice(&bytes[..32]);
    let created_at = u64::from_be_bytes(
        bytes[32..40]
            .try_into()
            .expect("8-byte timestamp slice has exact length"),
    );
    validate_authorization_timestamp(created_at)?;
    let mut signature = [0_u8; 64];
    signature.copy_from_slice(&bytes[40..104]);
    Ok(MarmotAuthorizationProof {
        signer_pubkey,
        created_at,
        signature,
    })
}

/// Encode a canonical 3,836-byte `AccountIdentityProofV3`.
pub fn encode_account_identity_proof_v3(proof: &AccountIdentityProofV3) -> Result<Vec<u8>, String> {
    let classical = encode_marmot_authorization_proof(&proof.classical_proof)?;
    let mut out = Vec::with_capacity(ACCOUNT_IDENTITY_PROOF_V3_LEN);
    out.extend_from_slice(&classical);
    out.extend_from_slice(&proof.pq_pubkey);
    out.extend_from_slice(&proof.pq_signature);
    debug_assert_eq!(out.len(), ACCOUNT_IDENTITY_PROOF_V3_LEN);
    Ok(out)
}

/// Decode a strict 3,836-byte `AccountIdentityProofV3`.
pub fn decode_account_identity_proof_v3(bytes: &[u8]) -> Result<AccountIdentityProofV3, String> {
    if bytes.len() != ACCOUNT_IDENTITY_PROOF_V3_LEN {
        return Err(format!(
            "AccountIdentityProofV3 must be exactly {ACCOUNT_IDENTITY_PROOF_V3_LEN} bytes, got {}",
            bytes.len()
        ));
    }
    let classical_proof =
        decode_marmot_authorization_proof(&bytes[..MARMOT_AUTHORIZATION_PROOF_LEN])?;
    let pq_pubkey_end = MARMOT_AUTHORIZATION_PROOF_LEN + ML_DSA_44_PUBLIC_KEY_LEN;
    let mut pq_pubkey = [0_u8; ML_DSA_44_PUBLIC_KEY_LEN];
    pq_pubkey.copy_from_slice(&bytes[MARMOT_AUTHORIZATION_PROOF_LEN..pq_pubkey_end]);
    let mut pq_signature = [0_u8; ML_DSA_44_SIGNATURE_LEN];
    pq_signature.copy_from_slice(&bytes[pq_pubkey_end..]);
    Ok(AccountIdentityProofV3 {
        classical_proof,
        pq_pubkey,
        pq_signature,
    })
}

/// Encode `AccountIdentityProofV3TBS` under the Marmot binary profile.
pub fn encode_account_identity_proof_v3_tbs(
    tbs: &AccountIdentityProofV3TBS,
) -> Result<Vec<u8>, String> {
    validate_authorization_timestamp(tbs.created_at)?;
    if tbs.mls_signature_key.is_empty()
        || tbs.mls_signature_key.len() > ACCOUNT_IDENTITY_PROOF_V3_MAX_MLS_SIGNATURE_KEY_LEN
    {
        return Err(format!(
            "AccountIdentityProofV3TBS mls_signature_key length must be in 1..={ACCOUNT_IDENTITY_PROOF_V3_MAX_MLS_SIGNATURE_KEY_LEN}"
        ));
    }
    let mut out = Vec::with_capacity(32 + 8 + 2 + 2 + 2 + tbs.mls_signature_key.len() + 32);
    out.extend_from_slice(&tbs.signer_pubkey);
    out.extend_from_slice(&tbs.created_at.to_be_bytes());
    out.extend_from_slice(&tbs.ciphersuite.to_be_bytes());
    out.extend_from_slice(&tbs.signature_scheme.to_be_bytes());
    encode_var_bytes(&tbs.mls_signature_key, &mut out);
    out.extend_from_slice(&tbs.pq_pubkey_hash);
    Ok(out)
}

/// Decode `AccountIdentityProofV3TBS` under the strict Marmot binary profile.
pub fn decode_account_identity_proof_v3_tbs(
    bytes: &[u8],
) -> Result<AccountIdentityProofV3TBS, String> {
    const HEADER_LEN: usize = 32 + 8 + 2 + 2;
    if bytes.len() < HEADER_LEN + 32 {
        return Err("AccountIdentityProofV3TBS is truncated".into());
    }
    let mut signer_pubkey = [0_u8; 32];
    signer_pubkey.copy_from_slice(&bytes[..32]);
    let created_at = u64::from_be_bytes(
        bytes[32..40]
            .try_into()
            .expect("8-byte timestamp slice has exact length"),
    );
    validate_authorization_timestamp(created_at)?;
    let ciphersuite = u16::from_be_bytes([bytes[40], bytes[41]]);
    let signature_scheme = u16::from_be_bytes([bytes[42], bytes[43]]);

    let mut cursor = &bytes[HEADER_LEN..];
    let mls_signature_key = decode_var_bytes(
        &mut cursor,
        ACCOUNT_IDENTITY_PROOF_V3_MAX_MLS_SIGNATURE_KEY_LEN,
        "AccountIdentityProofV3TBS mls_signature_key",
    )?;
    if mls_signature_key.is_empty() {
        return Err("AccountIdentityProofV3TBS mls_signature_key must not be empty".into());
    }
    if cursor.len() < 32 {
        return Err("AccountIdentityProofV3TBS pq_pubkey_hash is truncated".into());
    }
    if cursor.len() > 32 {
        return Err("AccountIdentityProofV3TBS has trailing bytes".into());
    }
    let mut pq_pubkey_hash = [0_u8; 32];
    pq_pubkey_hash.copy_from_slice(cursor);

    Ok(AccountIdentityProofV3TBS {
        signer_pubkey,
        created_at,
        ciphersuite,
        signature_scheme,
        mls_signature_key,
        pq_pubkey_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode_exact<const N: usize>(s: &str) -> [u8; N] {
        let bytes = hex::decode(s).expect("valid fixture hex");
        bytes.try_into().expect("exact fixture length")
    }

    #[test]
    fn ml_dsa_context_is_exact_32_ascii_bytes() {
        assert_eq!(ACCOUNT_IDENTITY_PROOF_V3_ML_DSA_CONTEXT.len(), 32);
        assert_eq!(
            ACCOUNT_IDENTITY_PROOF_V3_ML_DSA_CONTEXT,
            b"marmot.account-identity-proof.v3"
        );
        assert_eq!(ACCOUNT_IDENTITY_PROOF_V3_LEN, 3836);
    }

    #[test]
    fn spec_fixture1_and_fixture2_tbs_encodings_match_exact_vectors() {
        let signer_pubkey: [u8; 32] =
            hex_decode_exact("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9");
        let pq_hash: [u8; 32] =
            hex_decode_exact("40e1dc0c5dabf496225cf8d8883d1862c899d15c4956c4805d52ec028fca5eee");
        let created_at = 1_796_000_000_u64;

        // Fixture 1: 0x0001 / Ed25519 leaf (000102..1f)
        let leaf_key_1: Vec<u8> = (0_u8..32).collect();
        let tbs_1 = AccountIdentityProofV3TBS {
            signer_pubkey,
            created_at,
            ciphersuite: 0x0001,
            signature_scheme: 0x0807,
            mls_signature_key: leaf_key_1,
            pq_pubkey_hash: pq_hash,
        };
        let tbs_1_bytes = encode_account_identity_proof_v3_tbs(&tbs_1).unwrap();
        assert_eq!(tbs_1_bytes.len(), 109);
        assert_eq!(
            hex::encode(&tbs_1_bytes),
            "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9\
             000000006b0cc9000001080720000102030405060708090a0b0c0d0e0f101112\
             131415161718191a1b1c1d1e1f40e1dc0c5dabf496225cf8d8883d1862c899d1\
             5c4956c4805d52ec028fca5eee"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&tbs_1_bytes)),
            "db7c622f615d13fd350c01e50261750206d97e88a6b163c9046f8f048b5efa2b"
        );
        assert_eq!(
            decode_account_identity_proof_v3_tbs(&tbs_1_bytes).unwrap(),
            tbs_1
        );

        // Fixture 2: 0x0020 / ML-DSA-44 leaf (0x11 * 1312)
        let leaf_key_2 = vec![0x11_u8; 1312];
        let tbs_2 = AccountIdentityProofV3TBS {
            signer_pubkey,
            created_at,
            ciphersuite: 0x0020,
            signature_scheme: 0x0904,
            mls_signature_key: leaf_key_2,
            pq_pubkey_hash: pq_hash,
        };
        let tbs_2_bytes = encode_account_identity_proof_v3_tbs(&tbs_2).unwrap();
        assert_eq!(tbs_2_bytes.len(), 1390);
        assert_eq!(
            hex::encode(Sha256::digest(&tbs_2_bytes)),
            "4903951ca6ffb495ac5b7c6f664f74fd8f31dc0c677fb5f668fcd7e4af2f5e6f"
        );
        assert_eq!(
            decode_account_identity_proof_v3_tbs(&tbs_2_bytes).unwrap(),
            tbs_2
        );
    }

    #[test]
    fn v3_proof_and_tbs_round_trip_and_reject_non_canonical_inputs() {
        let proof = AccountIdentityProofV3 {
            classical_proof: MarmotAuthorizationProof {
                signer_pubkey: [0xaa; 32],
                created_at: 1_796_000_000,
                signature: [0xbb; 64],
            },
            pq_pubkey: [0xcc; ML_DSA_44_PUBLIC_KEY_LEN],
            pq_signature: [0xdd; ML_DSA_44_SIGNATURE_LEN],
        };
        let encoded = encode_account_identity_proof_v3(&proof).unwrap();
        assert_eq!(encoded.len(), ACCOUNT_IDENTITY_PROOF_V3_LEN);
        assert_eq!(decode_account_identity_proof_v3(&encoded).unwrap(), proof);

        // Reject wrong widths.
        assert!(
            decode_account_identity_proof_v3(&encoded[..ACCOUNT_IDENTITY_PROOF_V3_LEN - 1])
                .is_err()
        );
        let mut oversize = encoded.clone();
        oversize.push(0);
        assert!(decode_account_identity_proof_v3(&oversize).is_err());

        // Reject out-of-range timestamps.
        for bad_ts in [0_u64, ACCOUNT_IDENTITY_PROOF_V3_MAX_TIMESTAMP + 1] {
            let mut bad_proof = proof.clone();
            bad_proof.classical_proof.created_at = bad_ts;
            assert!(encode_account_identity_proof_v3(&bad_proof).is_err());

            let mut raw = encoded.clone();
            raw[32..40].copy_from_slice(&bad_ts.to_be_bytes());
            assert!(decode_account_identity_proof_v3(&raw).is_err());

            let bad_tbs = AccountIdentityProofV3TBS {
                signer_pubkey: [0x11; 32],
                created_at: bad_ts,
                ciphersuite: 1,
                signature_scheme: 0x0807,
                mls_signature_key: vec![0x22; 32],
                pq_pubkey_hash: [0x33; 32],
            };
            assert!(encode_account_identity_proof_v3_tbs(&bad_tbs).is_err());
        }

        // Accept max boundary timestamp 2^53 - 1 and 8192-byte mls_signature_key.
        let max_tbs = AccountIdentityProofV3TBS {
            signer_pubkey: [0x11; 32],
            created_at: ACCOUNT_IDENTITY_PROOF_V3_MAX_TIMESTAMP,
            ciphersuite: 0x0020,
            signature_scheme: 0x0904,
            mls_signature_key: vec![0x22; ACCOUNT_IDENTITY_PROOF_V3_MAX_MLS_SIGNATURE_KEY_LEN],
            pq_pubkey_hash: [0x33; 32],
        };
        let encoded_max_tbs = encode_account_identity_proof_v3_tbs(&max_tbs).unwrap();
        assert_eq!(
            decode_account_identity_proof_v3_tbs(&encoded_max_tbs).unwrap(),
            max_tbs
        );

        // Reject empty or > 8192 mls_signature_key.
        let empty_tbs = AccountIdentityProofV3TBS {
            mls_signature_key: Vec::new(),
            ..max_tbs.clone()
        };
        assert!(encode_account_identity_proof_v3_tbs(&empty_tbs).is_err());
        let too_large_tbs = AccountIdentityProofV3TBS {
            mls_signature_key: vec![0x22; ACCOUNT_IDENTITY_PROOF_V3_MAX_MLS_SIGNATURE_KEY_LEN + 1],
            ..max_tbs
        };
        assert!(encode_account_identity_proof_v3_tbs(&too_large_tbs).is_err());

        // Reject trailing bytes and non-canonical QUIC varint in TBS.
        let valid_tbs = encode_account_identity_proof_v3_tbs(&AccountIdentityProofV3TBS {
            signer_pubkey: [0x11; 32],
            created_at: 100,
            ciphersuite: 1,
            signature_scheme: 0x0807,
            mls_signature_key: vec![0x22; 4],
            pq_pubkey_hash: [0x33; 32],
        })
        .unwrap();
        let mut with_trailing = valid_tbs.clone();
        with_trailing.push(0);
        assert!(decode_account_identity_proof_v3_tbs(&with_trailing).is_err());

        // Rewrite varint 0x04 -> non-minimal 2-byte [0x40, 0x04] at offset 44.
        let mut non_canonical = valid_tbs[..44].to_vec();
        non_canonical.extend_from_slice(&[0x40, 0x04]);
        non_canonical.extend_from_slice(&valid_tbs[45..]);
        assert!(decode_account_identity_proof_v3_tbs(&non_canonical).is_err());
    }
}
