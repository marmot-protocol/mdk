//! `marmot.transport.nostr.welcome-wrap-key.v1` (`0x8014`) wire structure,
//! codec, and fail-closed public-key validation.

use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

use super::codec::{decode_var_bytes, encode_var_bytes};

/// Registered HPKE KEM identifier for `MLKEM768-X25519` (`draft-ietf-hpke-pq`).
pub const NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519: u16 = 0x647a;
/// Exact byte length of a serialized `MLKEM768-X25519` encapsulation public key (`1184 + 32`).
pub const NOSTR_WELCOME_WRAP_KEY_MLKEM768_X25519_PK_LEN: usize = 1216;
/// Exact byte length of a serialized `MLKEM768-X25519` HPKE encapsulated key `enc`.
pub const NOSTR_WELCOME_WRAP_KEY_MLKEM768_X25519_ENC_LEN: usize = 1120;
/// Maximum permitted encoded `public_key<1..8192>` payload length.
pub const NOSTR_WELCOME_WRAP_KEY_MAX_PUBLIC_KEY_LEN: usize = 8192;
/// Canonical byte length of `NostrWelcomeWrapKeyV1` for `0x647a` (`2 + 2 + 1216`).
pub const NOSTR_WELCOME_WRAP_KEY_CANONICAL_LEN: usize = 1220;

/// Byte length of the packed 12-bit polynomial vector portion of an ML-KEM-768 `ek` (`3 * 384`).
const MLKEM768_EK_POLY_BYTES: usize = 1152;
/// Kyber/ML-KEM prime modulus `q = 3329` (FIPS 203 §7.2 modulus check).
const MLKEM768_MODULUS_Q: u16 = 3329;

/// KeyPackage-scoped transport-agnostic HPKE wrap public key carried under
/// `KeyPackage.extensions[app_data_dictionary][0x8014]`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NostrWelcomeWrapKeyV1 {
    pub kem_id: u16,
    pub public_key: Vec<u8>,
}

impl NostrWelcomeWrapKeyV1 {
    /// Construct and strictly validate a `NostrWelcomeWrapKeyV1`.
    pub fn new(kem_id: u16, public_key: Vec<u8>) -> Result<Self, String> {
        let value = Self { kem_id, public_key };
        value.validate()?;
        Ok(value)
    }

    /// Enforce supported KEM id, exact public-key length, FIPS 203 §7.2
    /// `< 3329` coefficient modulus check, and Curve25519 low-order point
    /// rejection (RFC 7748 §6.1 / RFC 9180 §7.1.1).
    pub fn validate(&self) -> Result<(), String> {
        if self.kem_id != NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519 {
            return Err(format!(
                "unsupported 0x8014 wrap-key kem_id {:#06x}",
                self.kem_id
            ));
        }
        if self.public_key.len() != NOSTR_WELCOME_WRAP_KEY_MLKEM768_X25519_PK_LEN {
            return Err(format!(
                "0x8014 0x647a public_key must be {} bytes, got {}",
                NOSTR_WELCOME_WRAP_KEY_MLKEM768_X25519_PK_LEN,
                self.public_key.len()
            ));
        }
        validate_mlkem768_x25519_public_key(&self.public_key)
    }
}

/// Validate a raw 1,216-byte `MLKEM768-X25519` (`0x647a`) encapsulation public
/// key (`ek_mlkem768[1184] || pk_x25519[32]`).
pub fn validate_mlkem768_x25519_public_key(public_key: &[u8]) -> Result<(), String> {
    if public_key.len() != NOSTR_WELCOME_WRAP_KEY_MLKEM768_X25519_PK_LEN {
        return Err(format!(
            "0x647a public key must be {} bytes, got {}",
            NOSTR_WELCOME_WRAP_KEY_MLKEM768_X25519_PK_LEN,
            public_key.len()
        ));
    }
    // 1. FIPS 203 §7.2 encapsulation key modulus check on all 768 packed 12-bit
    // coefficients in ek[0..1152]. Bytes [1152..1184] hold the seed `rho`.
    for (pair_index, chunk) in public_key[..MLKEM768_EK_POLY_BYTES]
        .as_chunks::<3>()
        .0
        .iter()
        .enumerate()
    {
        let b0 = u16::from(chunk[0]);
        let b1 = u16::from(chunk[1]);
        let b2 = u16::from(chunk[2]);
        let c0 = b0 | ((b1 & 0x0f) << 8);
        let c1 = (b1 >> 4) | (b2 << 4);
        if c0 >= MLKEM768_MODULUS_Q || c1 >= MLKEM768_MODULUS_Q {
            return Err(format!(
                "ML-KEM-768 encapsulation key coefficient pair {pair_index} fails < {MLKEM768_MODULUS_Q} check"
            ));
        }
    }
    // 2. Curve25519 low-order point check (RFC 7748 §6.1 / RFC 9180 §7.1.1):
    // multiplying a clamped scalar (multiple of cofactor 8) yields all-zero
    // shared secret iff the point has small order (0, 1, order-2/4/8, etc.).
    let x25519_bytes: [u8; 32] = public_key[NOSTR_WELCOME_WRAP_KEY_MLKEM768_X25519_PK_LEN - 32..]
        .try_into()
        .expect("slice length checked above");
    let probe = X25519StaticSecret::from([0x09; 32]);
    let peer = X25519PublicKey::from(x25519_bytes);
    if !probe.diffie_hellman(&peer).was_contributory() {
        return Err("0x647a X25519 public key is a low-order point".into());
    }
    Ok(())
}

/// Encode `NostrWelcomeWrapKeyV1` (`uint16 kem_id || opaque public_key<1..8192>`).
pub fn encode_nostr_welcome_wrap_key_v1(key: &NostrWelcomeWrapKeyV1) -> Result<Vec<u8>, String> {
    key.validate()?;
    let mut out = Vec::with_capacity(NOSTR_WELCOME_WRAP_KEY_CANONICAL_LEN);
    out.extend_from_slice(&key.kem_id.to_be_bytes());
    encode_var_bytes(&key.public_key, &mut out);
    Ok(out)
}

/// Decode and strictly validate `NostrWelcomeWrapKeyV1`, rejecting trailing
/// bytes, non-canonical QUIC varint lengths, unsupported KEMs, invalid ML-KEM
/// moduli, and low-order X25519 points.
pub fn decode_nostr_welcome_wrap_key_v1(bytes: &[u8]) -> Result<NostrWelcomeWrapKeyV1, String> {
    if bytes.len() < 2 {
        return Err("0x8014 wrap-key payload is truncated before kem_id".into());
    }
    let kem_id = u16::from_be_bytes([bytes[0], bytes[1]]);
    let mut cursor = &bytes[2..];
    let public_key = decode_var_bytes(
        &mut cursor,
        NOSTR_WELCOME_WRAP_KEY_MAX_PUBLIC_KEY_LEN,
        "0x8014 wrap public_key",
    )?;
    if !cursor.is_empty() {
        return Err("0x8014 wrap-key payload has trailing bytes".into());
    }
    if public_key.is_empty() {
        return Err("0x8014 wrap public_key must not be empty".into());
    }
    NostrWelcomeWrapKeyV1::new(kem_id, public_key)
}
