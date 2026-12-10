//! `marmot.member.leaf-instance.v1` (`0x8013`) wire structure and codec.
//!
//! Each active member `LeafNode` may carry a fresh non-zero 32-byte CSPRNG
//! `instance_id` scoped to one membership lifetime in one group. Features such
//! as `marmot-push-v2` bind records to `(member_id, leaf_index,
//! leaf_instance_id)` so re-adding an account at the same `leaf_index` (even
//! reusing a prior `signature_key`) cannot resurrect records signed under an
//! earlier membership, while ordinary `Update` / `UpdatePath` rotations preserve
//! `instance_id` unchanged.

use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use std::fmt;

/// Exact byte length of a [`LeafInstanceV1`] identifier (`32` raw bytes).
pub const LEAF_INSTANCE_ID_LEN: usize = 32;

/// Fixed 32-byte non-zero per-membership instance identifier carried in
/// `LeafNode.extensions.app_data_dictionary[0x8013]`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct LeafInstanceV1([u8; LEAF_INSTANCE_ID_LEN]);

impl<'de> Deserialize<'de> for LeafInstanceV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let bytes = <[u8; LEAF_INSTANCE_ID_LEN]>::deserialize(deserializer)?;
        Self::new(bytes).map_err(D::Error::custom)
    }
}

impl LeafInstanceV1 {
    /// Wrap a 32-byte instance identifier, rejecting the forbidden all-zero value.
    pub fn new(bytes: [u8; LEAF_INSTANCE_ID_LEN]) -> Result<Self, String> {
        if bytes == [0_u8; LEAF_INSTANCE_ID_LEN] {
            return Err("leaf instance id must not be all-zero".to_owned());
        }
        Ok(Self(bytes))
    }

    pub const fn as_bytes(&self) -> &[u8; LEAF_INSTANCE_ID_LEN] {
        &self.0
    }

    pub const fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Encode as 64 lowercase hexadecimal characters.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Parse from exactly 64 lowercase hexadecimal characters, rejecting all-zero.
    pub fn from_hex(value: &str) -> Result<Self, String> {
        if value.len() != LEAF_INSTANCE_ID_LEN * 2
            || !value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("leaf instance id must be 64 lowercase hex chars".to_owned());
        }
        let decoded = hex::decode(value)
            .map_err(|_| "leaf instance id must be 64 lowercase hex chars".to_owned())?;
        decode_leaf_instance_v1(&decoded)
    }
}

impl fmt::Debug for LeafInstanceV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("LeafInstanceV1")
            .field(&self.to_hex())
            .finish()
    }
}

/// Encode `LeafInstanceV1` using the Marmot canonical binary profile:
/// exact 32 raw bytes with no length prefix and no trailing bytes.
pub fn encode_leaf_instance_v1(instance: &LeafInstanceV1) -> Vec<u8> {
    instance.0.to_vec()
}

/// Decode `LeafInstanceV1` strictly: exact 32 bytes and not all-zero.
pub fn decode_leaf_instance_v1(bytes: &[u8]) -> Result<LeafInstanceV1, String> {
    let raw: [u8; LEAF_INSTANCE_ID_LEN] = bytes
        .try_into()
        .map_err(|_| "leaf instance id must be exactly 32 bytes".to_owned())?;
    LeafInstanceV1::new(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaf_instance_spec_vector_and_validation() {
        // Canonical vector from app-components/leaf-instance-v1.md ("Test vector").
        let raw = [0xaa_u8; LEAF_INSTANCE_ID_LEN];
        let instance = LeafInstanceV1::new(raw).expect("non-zero vector is valid");
        let encoded = encode_leaf_instance_v1(&instance);
        assert_eq!(encoded.len(), 32);
        assert_eq!(encoded.as_slice(), &raw);
        assert_eq!(
            instance.to_hex(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert_eq!(decode_leaf_instance_v1(&encoded).unwrap(), instance);
        assert_eq!(
            LeafInstanceV1::from_hex(&instance.to_hex()).unwrap(),
            instance
        );

        // Reject forbidden all-zero and non-canonical lengths/encodings.
        assert!(LeafInstanceV1::new([0_u8; 32]).is_err());
        assert!(
            serde_json::from_slice::<LeafInstanceV1>(&serde_json::to_vec(&[0_u8; 32]).unwrap())
                .is_err()
        );
        assert!(decode_leaf_instance_v1(&[]).is_err());
        assert!(decode_leaf_instance_v1(&[0xaa_u8; 31]).is_err());
        assert!(decode_leaf_instance_v1(&[0xaa_u8; 33]).is_err());
        assert!(decode_leaf_instance_v1(&[0_u8; 32]).is_err());
        assert!(LeafInstanceV1::from_hex(&"00".repeat(32)).is_err());
        assert!(LeafInstanceV1::from_hex(&"AA".repeat(32)).is_err());
        assert!(LeafInstanceV1::from_hex(&"aa".repeat(31)).is_err());
        assert!(LeafInstanceV1::from_hex(&"aa".repeat(33)).is_err());
        assert!(LeafInstanceV1::from_hex(&format!("{}zz", "aa".repeat(31))).is_err());
    }
}
