//! Encrypted out-of-band ratchet tree blob format and verification
//! (`features/ratchet-tree-reference.md`, marmot-protocol/mdk#3516).
//!
//! Wire format:
//! ```text
//! plain = uint32_be(len(tree_bytes)) || tree_bytes || 0x00 * (padded_len(len(tree_bytes)) - len(tree_bytes))
//! blob  = nonce[12] || ChaCha20-Poly1305.encrypt(tree_key, nonce, plain, "marmot-ratchet-tree-v1")
//! ```

use cgka_traits::error::EngineError;
use cgka_traits::ratchet_tree_reference::{
    RATCHET_TREE_AEAD_AAD, RATCHET_TREE_MIN_BLOB_SIZE, RatchetTreeReference,
};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use openmls::prelude::RatchetTreeIn;
use sha2::{Digest, Sha256};
use std::fmt;
use thiserror::Error;
use tls_codec::Deserialize as _;
use zeroize::Zeroizing;

const BLOB_NONCE_LEN: usize = 12;
const BLOB_LEN_PREFIX_BYTES: usize = 4;
const BLOB_TAG_LEN: usize = 16;
const BLOB_MIN_PADDING_BYTES: usize = 32;

/// 32-byte `MLS-Exporter("marmot", "ratchet-tree-v1", 32)` key protecting an
/// external ratchet tree blob. Redacted on `Debug` and zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct RatchetTreeBlobKey(Zeroizing<[u8; 32]>);

impl RatchetTreeBlobKey {
    /// Wrap a 32-byte exported secret.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Copy a 32-byte secret slice into a redacted, zeroized key wrapper.
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, EngineError> {
        let bytes: [u8; 32] = slice.try_into().map_err(|_| {
            EngineError::Backend("MLS ratchet-tree exporter secret must be 32 bytes".into())
        })?;
        Ok(Self::from_bytes(bytes))
    }

    /// Borrow the raw key bytes for AEAD encryption or decryption only.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for RatchetTreeBlobKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RatchetTreeBlobKey([redacted])")
    }
}

/// Classification of ratchet-tree blob verification failures under Rule R4.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum RatchetTreeBlobError {
    /// Bytes did not match the declared `blob_size` and `blob_sha256`
    /// (*unavailable*: try next locator or retry until `available_until`).
    #[error("ratchet tree blob length or SHA-256 did not match reference")]
    HashOrSizeMismatch,
    /// Bytes matched `blob_sha256`, but AEAD authentication, padding, length,
    /// or TLS decoding failed (*reference invalid*: reject only this delivery).
    #[error("ratchet tree blob failed cryptographic or framing verification: {0}")]
    InvalidBlob(&'static str),
}

/// NIP-44 `calc_padded_len` without the 65,535-byte cap.
///
/// For `L <= 32`, returns `32`; otherwise returns the smallest multiple of
/// `chunk` at least `L`, where `chunk` is `32` if `next_power_of_two(L) <= 256`
/// and `next_power_of_two(L) / 8` otherwise.
pub fn padded_len(unpadded_len: usize) -> Result<usize, EngineError> {
    if unpadded_len == 0 {
        return Err(EngineError::Serialize(
            "ratchet tree plaintext length must be at least 1".into(),
        ));
    }
    let len = u64::try_from(unpadded_len)
        .map_err(|_| EngineError::Serialize("ratchet tree length overflow".into()))?;
    if len <= BLOB_MIN_PADDING_BYTES as u64 {
        return Ok(BLOB_MIN_PADDING_BYTES);
    }
    let next_power = len
        .checked_next_power_of_two()
        .ok_or_else(|| EngineError::Serialize("ratchet tree padding overflow".into()))?;
    let chunk = if next_power <= 256 {
        32
    } else {
        next_power / 8
    };
    let padded = chunk
        .checked_mul(((len - 1) / chunk) + 1)
        .ok_or_else(|| EngineError::Serialize("ratchet tree padding overflow".into()))?;
    usize::try_from(padded)
        .map_err(|_| EngineError::Serialize("ratchet tree padded length exceeds usize".into()))
}

/// Encrypt TLS-serialized `optional<Node> ratchet_tree<V>` bytes under `key`
/// and `nonce` per `features/ratchet-tree-reference.md`.
pub fn encrypt_ratchet_tree_blob(
    ratchet_tree_tls: &[u8],
    key: &RatchetTreeBlobKey,
    nonce: [u8; 12],
) -> Result<Vec<u8>, EngineError> {
    let len_u32 = u32::try_from(ratchet_tree_tls.len())
        .ok()
        .filter(|len| *len >= 1)
        .ok_or_else(|| EngineError::Serialize("invalid ratchet tree byte length".into()))?;
    let padded = padded_len(ratchet_tree_tls.len())?;
    let total_plain = BLOB_LEN_PREFIX_BYTES
        .checked_add(padded)
        .ok_or_else(|| EngineError::Serialize("ratchet tree plaintext overflow".into()))?;
    let total_blob = BLOB_NONCE_LEN
        .checked_add(total_plain)
        .and_then(|v| v.checked_add(BLOB_TAG_LEN))
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| EngineError::Serialize("ratchet tree blob exceeds u32 size".into()))?;
    let mut plain = Zeroizing::new(vec![0u8; total_plain]);
    plain[..BLOB_LEN_PREFIX_BYTES].copy_from_slice(&len_u32.to_be_bytes());
    plain[BLOB_LEN_PREFIX_BYTES..BLOB_LEN_PREFIX_BYTES + ratchet_tree_tls.len()]
        .copy_from_slice(ratchet_tree_tls);

    let cipher = ChaCha20Poly1305::new(key.as_bytes().into());
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plain.as_slice(),
                aad: RATCHET_TREE_AEAD_AAD,
            },
        )
        .map_err(|_| EngineError::Backend("ratchet tree AEAD encryption failed".into()))?;

    let mut blob = Vec::with_capacity(total_blob as usize);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

/// Verify `blob` against `reference` (`blob_size` + `blob_sha256`), decrypt
/// under `key`, enforce canonical NIP-44 padding and trailing zeros, and
/// verify exact TLS deserialization as `RatchetTreeIn`.
pub fn decrypt_and_verify_ratchet_tree_blob(
    blob: &[u8],
    reference: &RatchetTreeReference,
    key: &RatchetTreeBlobKey,
) -> Result<Vec<u8>, RatchetTreeBlobError> {
    if reference.blob_size < RATCHET_TREE_MIN_BLOB_SIZE
        || u32::try_from(blob.len()).ok() != Some(reference.blob_size)
        || <[u8; 32]>::from(Sha256::digest(blob)) != reference.blob_sha256
    {
        return Err(RatchetTreeBlobError::HashOrSizeMismatch);
    }
    if blob.len() < RATCHET_TREE_MIN_BLOB_SIZE as usize {
        return Err(RatchetTreeBlobError::InvalidBlob("blob_too_short"));
    }
    let (nonce, ciphertext) = blob.split_at(BLOB_NONCE_LEN);
    let cipher = ChaCha20Poly1305::new(key.as_bytes().into());
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: RATCHET_TREE_AEAD_AAD,
                },
            )
            .map_err(|_| RatchetTreeBlobError::InvalidBlob("aead_decrypt_failed"))?,
    );
    if plain.len() < BLOB_LEN_PREFIX_BYTES + BLOB_MIN_PADDING_BYTES {
        return Err(RatchetTreeBlobError::InvalidBlob("plaintext_too_short"));
    }
    let declared_len = u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]) as usize;
    let body_len = plain.len() - BLOB_LEN_PREFIX_BYTES;
    if declared_len == 0 || declared_len > body_len {
        return Err(RatchetTreeBlobError::InvalidBlob("invalid_length_prefix"));
    }
    let expected_padded = padded_len(declared_len)
        .map_err(|_| RatchetTreeBlobError::InvalidBlob("invalid_length_prefix"))?;
    if body_len != expected_padded {
        return Err(RatchetTreeBlobError::InvalidBlob("non_canonical_padding"));
    }
    let tree_bytes = &plain[BLOB_LEN_PREFIX_BYTES..BLOB_LEN_PREFIX_BYTES + declared_len];
    let padding = &plain[BLOB_LEN_PREFIX_BYTES + declared_len..];
    if padding.iter().any(|&byte| byte != 0) {
        return Err(RatchetTreeBlobError::InvalidBlob("non_zero_padding"));
    }
    RatchetTreeIn::tls_deserialize_exact(tree_bytes)
        .map_err(|_| RatchetTreeBlobError::InvalidBlob("ratchet_tree_decode_failed"))?;
    Ok(tree_bytes.to_vec())
}
