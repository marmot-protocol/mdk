//! `marmot.group.reinit.v1` (`0x8010`) wire structures and codecs.
//!
//! Carries either:
//! - `record_type = reinit_origin(1)` in `G_new`'s `GroupContext`
//!   `app_data_dictionary[0x8010]` (`GroupReInitOriginV1`), or
//! - `record_type = leaf_proof(2)` in a non-creator unpublished `ReInit`
//!   `KeyPackage` and Epoch-1 `G_new` `LeafNode`
//!   `app_data_dictionary[0x8010]` (`ReInitLeafProofV1`).

use serde::{Deserialize, Serialize};

use super::codec::{decode_var_bytes, encode_component_vectors, encode_var_bytes};

/// `ReInitRecordType::reinit_origin`.
pub const GROUP_REINIT_RECORD_TYPE_ORIGIN: u8 = 1;
/// `ReInitRecordType::leaf_proof`.
pub const GROUP_REINIT_RECORD_TYPE_LEAF_PROOF: u8 = 2;

/// Maximum length of `old_group_id` in bytes (`opaque old_group_id<1..255>`).
pub const GROUP_REINIT_OLD_GROUP_ID_MAX_LEN: usize = 255;
/// Maximum length of signature keys and signatures (`opaque ...<1..8192>`).
pub const GROUP_REINIT_KEY_OR_SIG_MAX_LEN: usize = 8192;

/// `SignWithLabel`'s full RFC 9420 §5.1.2 `SignContent.label` for `"MarmotReInitLeafV1"`.
pub const REINIT_LEAF_PROOF_SIGN_LABEL: &[u8] = b"MLS 1.0 MarmotReInitLeafV1";

/// Fixed minimum remaining lifetime (7 days) required on every staged `kind 463`
/// offer at `ReInit` Commit construction and when deciding `kind 462` offer reuse.
pub const REINIT_MIN_OFFER_REMAINING_LIFETIME_SECS: u64 = 604_800;

/// Maximum offer lifetime and default predecessor PSK abandonment horizon (84 days).
pub const REINIT_MAX_OFFER_LIFETIME_SECS: u64 = 7_261_200;

/// Authenticated predecessor binding carried in `G_new`'s `GroupContext`
/// `app_data_dictionary[0x8010]` (`record_type = 1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupReInitOriginV1 {
    pub old_group_id: Vec<u8>,
    pub old_group_epoch: u64,
    pub primary_creator_signature_key: Vec<u8>,
}

/// Predecessor leaf proof carried in `LeafNode` `app_data_dictionary[0x8010]`
/// (`record_type = 2`) on non-creator `ReInit` KeyPackages and `G_new` Epoch-1 leaves.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReInitLeafProofV1 {
    pub old_leaf_index: u32,
    pub predecessor_signature: Vec<u8>,
}

/// Polymorphic `0x8010` component value decoded from an `app_data_dictionary` entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupReInitComponentV1 {
    Origin(GroupReInitOriginV1),
    LeafProof(ReInitLeafProofV1),
}

/// Canonical content signed under `MarmotReInitLeafV1` by a surviving non-creator
/// leaf's `G_old` leaf keypair.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReInitLeafProofContentV1 {
    pub old_group_id: Vec<u8>,
    pub old_leaf_index: u32,
    pub old_leaf_signature_key: Vec<u8>,
    pub new_leaf_signature_key: Vec<u8>,
}

pub fn encode_group_reinit_component_v1(
    component: &GroupReInitComponentV1,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    match component {
        GroupReInitComponentV1::Origin(origin) => {
            validate_bounded_bytes(
                &origin.old_group_id,
                GROUP_REINIT_OLD_GROUP_ID_MAX_LEN,
                "reinit old_group_id",
            )?;
            validate_bounded_bytes(
                &origin.primary_creator_signature_key,
                GROUP_REINIT_KEY_OR_SIG_MAX_LEN,
                "reinit primary_creator_signature_key",
            )?;
            out.push(GROUP_REINIT_RECORD_TYPE_ORIGIN);
            encode_var_bytes(&origin.old_group_id, &mut out);
            out.extend_from_slice(&origin.old_group_epoch.to_be_bytes());
            encode_var_bytes(&origin.primary_creator_signature_key, &mut out);
        }
        GroupReInitComponentV1::LeafProof(proof) => {
            validate_bounded_bytes(
                &proof.predecessor_signature,
                GROUP_REINIT_KEY_OR_SIG_MAX_LEN,
                "reinit predecessor_signature",
            )?;
            out.push(GROUP_REINIT_RECORD_TYPE_LEAF_PROOF);
            out.extend_from_slice(&proof.old_leaf_index.to_be_bytes());
            encode_var_bytes(&proof.predecessor_signature, &mut out);
        }
    }
    Ok(out)
}

/// Decode one `GroupReInitComponentV1` with zero trailing bytes.
pub fn decode_group_reinit_component_v1(bytes: &[u8]) -> Result<GroupReInitComponentV1, String> {
    let (&record_type, mut cursor) = bytes
        .split_first()
        .ok_or_else(|| "reinit component is empty".to_owned())?;
    let decoded = match record_type {
        GROUP_REINIT_RECORD_TYPE_ORIGIN => {
            let old_group_id = decode_var_bytes(
                &mut cursor,
                GROUP_REINIT_OLD_GROUP_ID_MAX_LEN,
                "reinit old_group_id",
            )?;
            validate_bounded_bytes(
                &old_group_id,
                GROUP_REINIT_OLD_GROUP_ID_MAX_LEN,
                "reinit old_group_id",
            )?;
            let old_group_epoch = take_u64(&mut cursor, "reinit old_group_epoch")?;
            let primary_creator_signature_key = decode_var_bytes(
                &mut cursor,
                GROUP_REINIT_KEY_OR_SIG_MAX_LEN,
                "reinit primary_creator_signature_key",
            )?;
            validate_bounded_bytes(
                &primary_creator_signature_key,
                GROUP_REINIT_KEY_OR_SIG_MAX_LEN,
                "reinit primary_creator_signature_key",
            )?;
            GroupReInitComponentV1::Origin(GroupReInitOriginV1 {
                old_group_id,
                old_group_epoch,
                primary_creator_signature_key,
            })
        }
        GROUP_REINIT_RECORD_TYPE_LEAF_PROOF => {
            let old_leaf_index = take_u32(&mut cursor, "reinit old_leaf_index")?;
            let predecessor_signature = decode_var_bytes(
                &mut cursor,
                GROUP_REINIT_KEY_OR_SIG_MAX_LEN,
                "reinit predecessor_signature",
            )?;
            validate_bounded_bytes(
                &predecessor_signature,
                GROUP_REINIT_KEY_OR_SIG_MAX_LEN,
                "reinit predecessor_signature",
            )?;
            GroupReInitComponentV1::LeafProof(ReInitLeafProofV1 {
                old_leaf_index,
                predecessor_signature,
            })
        }
        0 => return Err("reinit component uses reserved record_type 0".to_owned()),
        _ => return Err("reinit component has unknown record_type".to_owned()),
    };
    if !cursor.is_empty() {
        return Err("reinit component has trailing bytes".to_owned());
    }
    Ok(decoded)
}

pub fn encode_group_reinit_origin_v1(origin: &GroupReInitOriginV1) -> Result<Vec<u8>, String> {
    encode_group_reinit_component_v1(&GroupReInitComponentV1::Origin(origin.clone()))
}

pub fn decode_group_reinit_origin_v1(bytes: &[u8]) -> Result<GroupReInitOriginV1, String> {
    match decode_group_reinit_component_v1(bytes)? {
        GroupReInitComponentV1::Origin(origin) => Ok(origin),
        GroupReInitComponentV1::LeafProof(_) => {
            Err("expected reinit_origin(1) component in GroupContext, found leaf_proof(2)".into())
        }
    }
}

pub fn encode_reinit_leaf_proof_v1(proof: &ReInitLeafProofV1) -> Result<Vec<u8>, String> {
    encode_group_reinit_component_v1(&GroupReInitComponentV1::LeafProof(proof.clone()))
}

pub fn decode_reinit_leaf_proof_v1(bytes: &[u8]) -> Result<ReInitLeafProofV1, String> {
    match decode_group_reinit_component_v1(bytes)? {
        GroupReInitComponentV1::LeafProof(proof) => Ok(proof),
        GroupReInitComponentV1::Origin(_) => {
            Err("expected leaf_proof(2) component in LeafNode, found reinit_origin(1)".into())
        }
    }
}

pub fn encode_reinit_leaf_proof_content_v1(
    content: &ReInitLeafProofContentV1,
) -> Result<Vec<u8>, String> {
    validate_bounded_bytes(
        &content.old_group_id,
        GROUP_REINIT_OLD_GROUP_ID_MAX_LEN,
        "reinit leaf proof old_group_id",
    )?;
    validate_bounded_bytes(
        &content.old_leaf_signature_key,
        GROUP_REINIT_KEY_OR_SIG_MAX_LEN,
        "reinit leaf proof old_leaf_signature_key",
    )?;
    validate_bounded_bytes(
        &content.new_leaf_signature_key,
        GROUP_REINIT_KEY_OR_SIG_MAX_LEN,
        "reinit leaf proof new_leaf_signature_key",
    )?;
    let mut out = Vec::new();
    encode_var_bytes(&content.old_group_id, &mut out);
    out.extend_from_slice(&content.old_leaf_index.to_be_bytes());
    encode_var_bytes(&content.old_leaf_signature_key, &mut out);
    encode_var_bytes(&content.new_leaf_signature_key, &mut out);
    Ok(out)
}

pub fn decode_reinit_leaf_proof_content_v1(
    bytes: &[u8],
) -> Result<ReInitLeafProofContentV1, String> {
    let mut cursor = bytes;
    let old_group_id = decode_var_bytes(
        &mut cursor,
        GROUP_REINIT_OLD_GROUP_ID_MAX_LEN,
        "reinit leaf proof old_group_id",
    )?;
    validate_bounded_bytes(
        &old_group_id,
        GROUP_REINIT_OLD_GROUP_ID_MAX_LEN,
        "reinit leaf proof old_group_id",
    )?;
    let old_leaf_index = take_u32(&mut cursor, "reinit leaf proof old_leaf_index")?;
    let old_leaf_signature_key = decode_var_bytes(
        &mut cursor,
        GROUP_REINIT_KEY_OR_SIG_MAX_LEN,
        "reinit leaf proof old_leaf_signature_key",
    )?;
    validate_bounded_bytes(
        &old_leaf_signature_key,
        GROUP_REINIT_KEY_OR_SIG_MAX_LEN,
        "reinit leaf proof old_leaf_signature_key",
    )?;
    let new_leaf_signature_key = decode_var_bytes(
        &mut cursor,
        GROUP_REINIT_KEY_OR_SIG_MAX_LEN,
        "reinit leaf proof new_leaf_signature_key",
    )?;
    validate_bounded_bytes(
        &new_leaf_signature_key,
        GROUP_REINIT_KEY_OR_SIG_MAX_LEN,
        "reinit leaf proof new_leaf_signature_key",
    )?;
    if !cursor.is_empty() {
        return Err("reinit leaf proof content has trailing bytes".into());
    }
    Ok(ReInitLeafProofContentV1 {
        old_group_id,
        old_leaf_index,
        old_leaf_signature_key,
        new_leaf_signature_key,
    })
}

/// Build the RFC 9420 §5.1.2 `SignContent` signed by `old_leaf_index`'s `G_old`
/// leaf private key over label `"MarmotReInitLeafV1"`.
pub fn reinit_leaf_proof_sign_content(
    content: &ReInitLeafProofContentV1,
) -> Result<Vec<u8>, String> {
    let encoded = encode_reinit_leaf_proof_content_v1(content)?;
    Ok(encode_component_vectors(&[
        REINIT_LEAF_PROOF_SIGN_LABEL,
        &encoded,
    ]))
}

fn validate_bounded_bytes(value: &[u8], max_len: usize, label: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > max_len {
        return Err(format!("{label} must be 1 to {max_len} bytes"));
    }
    Ok(())
}

fn take_u32(cursor: &mut &[u8], label: &str) -> Result<u32, String> {
    let (bytes, rest) = cursor
        .split_first_chunk::<4>()
        .ok_or_else(|| format!("{label} is truncated"))?;
    *cursor = rest;
    Ok(u32::from_be_bytes(*bytes))
}

fn take_u64(cursor: &mut &[u8], label: &str) -> Result<u64, String> {
    let (bytes, rest) = cursor
        .split_first_chunk::<8>()
        .ok_or_else(|| format!("{label} is truncated"))?;
    *cursor = rest;
    Ok(u64::from_be_bytes(*bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reinit_origin_and_leaf_proof_round_trip_and_enforce_record_types() {
        let origin = GroupReInitOriginV1 {
            old_group_id: vec![0x11; 16],
            old_group_epoch: 7,
            primary_creator_signature_key: vec![0x22; 32],
        };
        let encoded_origin = encode_group_reinit_origin_v1(&origin).unwrap();
        assert_eq!(encoded_origin[0], GROUP_REINIT_RECORD_TYPE_ORIGIN);
        assert_eq!(
            decode_group_reinit_origin_v1(&encoded_origin).unwrap(),
            origin
        );
        assert!(decode_reinit_leaf_proof_v1(&encoded_origin).is_err());

        let mut trailing = encoded_origin.clone();
        trailing.push(0);
        assert!(decode_group_reinit_origin_v1(&trailing).is_err());
        assert!(
            decode_group_reinit_origin_v1(&encoded_origin[..encoded_origin.len() - 1]).is_err()
        );

        let proof = ReInitLeafProofV1 {
            old_leaf_index: 3,
            predecessor_signature: vec![0x33; 64],
        };
        let encoded_proof = encode_reinit_leaf_proof_v1(&proof).unwrap();
        assert_eq!(encoded_proof[0], GROUP_REINIT_RECORD_TYPE_LEAF_PROOF);
        assert_eq!(decode_reinit_leaf_proof_v1(&encoded_proof).unwrap(), proof);
        assert!(decode_group_reinit_origin_v1(&encoded_proof).is_err());

        let mut reserved = encoded_origin.clone();
        reserved[0] = 0;
        assert!(decode_group_reinit_component_v1(&reserved).is_err());
        reserved[0] = 3;
        assert!(decode_group_reinit_component_v1(&reserved).is_err());
        assert!(decode_group_reinit_component_v1(&[]).is_err());
    }

    #[test]
    fn reinit_bounds_are_enforced() {
        assert!(
            encode_group_reinit_origin_v1(&GroupReInitOriginV1 {
                old_group_id: vec![],
                old_group_epoch: 1,
                primary_creator_signature_key: vec![1; 32],
            })
            .is_err()
        );
        assert!(
            encode_group_reinit_origin_v1(&GroupReInitOriginV1 {
                old_group_id: vec![1; GROUP_REINIT_OLD_GROUP_ID_MAX_LEN + 1],
                old_group_epoch: 1,
                primary_creator_signature_key: vec![1; 32],
            })
            .is_err()
        );
        assert!(
            encode_reinit_leaf_proof_v1(&ReInitLeafProofV1 {
                old_leaf_index: 0,
                predecessor_signature: vec![],
            })
            .is_err()
        );
        assert!(
            encode_reinit_leaf_proof_v1(&ReInitLeafProofV1 {
                old_leaf_index: 0,
                predecessor_signature: vec![1; GROUP_REINIT_KEY_OR_SIG_MAX_LEN + 1],
            })
            .is_err()
        );
    }

    #[test]
    fn leaf_proof_sign_content_uses_mls10_label_prefix() {
        let content = ReInitLeafProofContentV1 {
            old_group_id: vec![0xaa; 16],
            old_leaf_index: 2,
            old_leaf_signature_key: vec![0xbb; 32],
            new_leaf_signature_key: vec![0xcc; 64],
        };
        let encoded = encode_reinit_leaf_proof_content_v1(&content).unwrap();
        assert_eq!(
            decode_reinit_leaf_proof_content_v1(&encoded).unwrap(),
            content
        );
        let sign_content = reinit_leaf_proof_sign_content(&content).unwrap();
        assert_eq!(sign_content[0], REINIT_LEAF_PROOF_SIGN_LABEL.len() as u8);
        assert!(sign_content[1..].starts_with(REINIT_LEAF_PROOF_SIGN_LABEL));
    }
}
