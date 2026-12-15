//! Seam 11 fuzz target: untrusted MLS app-component binary codecs (`0x800e`,
//! `0x800f`, `0x8010`, `0x8011`, `0x8013`) and `ReInit` in-group message
//! codecs (`kind 462` `ReInitKeyPackageRequestV1`, `kind 463`
//! `ReInitKeyPackageOfferV1`).
//!
//! Every admitted binary/JSON codec value must be canonical: re-encoding it
//! produces byte-identical output. Modes (selector byte `% 8`):
//!
//! - 0: `0x800e` `decode_device_roster_v1`
//! - 1: `0x800e` `decode_device_roster_update_v1` + `apply_device_roster_update_v1`
//! - 2: `0x800f` `decode_device_tag_v1` / `decode_device_tag_content_v1`
//! - 3: `0x8010` `decode_group_reinit_{component,origin}_v1` /
//!   `decode_reinit_leaf_proof{_content}_v1`
//! - 4: `0x8011` `decode_marmot_authorization_proof` /
//!   `decode_account_identity_proof_v3` / `decode_account_identity_proof_v3_tbs`
//! - 5: `0x8013` `decode_leaf_instance_v1` / `LeafInstanceV1::from_hex`
//! - 6: `kind 462` `ReInitKeyPackageRequestV1::decode` (with structural JSON
//!   bounds check before deserialization)
//! - 7: `kind 463` `ReInitKeyPackageOfferV1::{decode_binary, decode_base64}`
//!   plus 2048-byte-aligned framed probing so mutations reach every inner check.

use std::collections::BTreeMap;

use cgka_engine::reinit::{ReInitKeyPackageOfferV1, ReInitKeyPackageRequestV1};
use cgka_traits::app_components::{
    ACCOUNT_IDENTITY_PROOF_V3_LEN, AccountEntryV1, DeviceEntryV1, DeviceRosterV1, DeviceSettingsV1,
    DeviceStatusV1, GroupReInitComponentV1, LEAF_INSTANCE_ID_LEN, LeafInstanceV1,
    MARMOT_AUTHORIZATION_PROOF_LEN, apply_device_roster_update_v1,
    decode_account_identity_proof_v3, decode_account_identity_proof_v3_tbs,
    decode_device_roster_update_v1, decode_device_roster_v1, decode_device_tag_content_v1,
    decode_device_tag_v1, decode_group_reinit_component_v1, decode_group_reinit_origin_v1,
    decode_leaf_instance_v1, decode_marmot_authorization_proof,
    decode_reinit_leaf_proof_content_v1, decode_reinit_leaf_proof_v1,
    encode_account_identity_proof_v3, encode_account_identity_proof_v3_tbs,
    encode_device_roster_update_v1, encode_device_roster_v1, encode_device_tag_content_v1,
    encode_device_tag_v1, encode_group_reinit_component_v1, encode_group_reinit_origin_v1,
    encode_leaf_instance_v1, encode_marmot_authorization_proof,
    encode_reinit_leaf_proof_content_v1, encode_reinit_leaf_proof_v1,
    reinit_leaf_proof_sign_content,
};
use zeroize::Zeroizing;

use crate::MAX_INPUT_BYTES;
use crate::cursor::BoundedCursor;
use crate::json_bounds::validate_default_json_bounds;

/// Branch reached by one `app_components` input so corpus replay can pin seeds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Decoder admitted a canonical value and re-encoding matched byte-for-byte.
    Admitted,
    /// Decoder rejected the malformed/non-canonical value cleanly.
    Rejected,
    /// Raw JSON rejected by pre-parse structural depth/collection bounds.
    BoundsRejected,
}

/// Bounded entrypoint for Seam 11 (MLS app-component & ReInit codecs).
pub fn fuzz_app_components(raw: &[u8]) {
    let _ = app_components_outcome(raw);
}

/// Runs one input and reports the branch reached while asserting canonical
/// round-trip invariants for every admitted codec value.
pub fn app_components_outcome(raw: &[u8]) -> Outcome {
    let mut cursor = BoundedCursor::new(&raw[..raw.len().min(MAX_INPUT_BYTES)]);
    match cursor.take_u8() % 8 {
        0 => fuzz_device_roster(cursor.rest()),
        1 => fuzz_device_roster_update(cursor.rest()),
        2 => fuzz_device_tag(&mut cursor),
        3 => fuzz_group_reinit(&mut cursor),
        4 => fuzz_account_identity_proof_v3(&mut cursor),
        5 => fuzz_leaf_instance(&mut cursor),
        6 => fuzz_reinit_request_json(cursor.rest()),
        _ => fuzz_reinit_offer(&mut cursor),
    }
}

/// Check structural raw-JSON bounds before invoking
/// `ReInitKeyPackageRequestV1::decode`. Returns `false` if rejected by bounds.
pub fn fuzz_raw_reinit_request_json_bytes(raw_json: &[u8]) -> bool {
    fuzz_reinit_request_json(raw_json) != Outcome::BoundsRejected
}

fn synthetic_base_roster_bytes() -> Vec<u8> {
    let mut devices = BTreeMap::new();
    devices.insert(
        [0x11_u8; 32],
        DeviceEntryV1 {
            label: "primary".to_owned(),
            rename_id: Some([0x22_u8; 16]),
            client: "marmot-fuzz".to_owned(),
            platform: "synthetic".to_owned(),
            linked_at: 1_700_000_000,
            linked_by: None,
            settings: DeviceSettingsV1 {
                add_to_all_chats: true,
                bring_history: true,
                keep_while_inactive: false,
            },
            status: DeviceStatusV1::Active,
            announced_key_package: Some(vec![0x33_u8; 32]),
            tag_signature_key: Some(vec![0x44_u8; 32]),
            history_key: Some(vec![0x55_u8; 32]),
        },
    );
    let roster = DeviceRosterV1 {
        leaf_tag_key: Zeroizing::new([0xaa_u8; 32]),
        devices,
        rejected_slots: BTreeMap::new(),
        account: AccountEntryV1::default(),
    };
    encode_device_roster_v1(&roster).expect("synthetic base roster encodes")
}

fn fuzz_device_roster(bytes: &[u8]) -> Outcome {
    match decode_device_roster_v1(bytes) {
        Ok(roster) => {
            assert!(
                roster.validate().is_ok(),
                "decoded DeviceRosterV1 must satisfy validate()"
            );
            assert_eq!(
                encode_device_roster_v1(&roster).as_deref(),
                Ok(bytes),
                "admitted 0x800e DeviceRosterV1 must re-encode byte-for-byte"
            );
            Outcome::Admitted
        }
        Err(_) => Outcome::Rejected,
    }
}

fn fuzz_device_roster_update(bytes: &[u8]) -> Outcome {
    match decode_device_roster_update_v1(bytes) {
        Ok(update) => {
            assert_eq!(
                encode_device_roster_update_v1(&update).as_deref(),
                Ok(bytes),
                "admitted 0x800e DeviceRosterUpdateV1 must re-encode byte-for-byte"
            );
            let base = synthetic_base_roster_bytes();
            if let Ok(next_bytes) = apply_device_roster_update_v1(&base, bytes) {
                let decoded = decode_device_roster_v1(&next_bytes)
                    .expect("applied roster update produces valid DeviceRosterV1");
                assert_eq!(
                    encode_device_roster_v1(&decoded).as_deref(),
                    Ok(next_bytes.as_slice()),
                    "applied DeviceRosterV1 must remain canonical"
                );
            }
            Outcome::Admitted
        }
        Err(_) => Outcome::Rejected,
    }
}

fn fuzz_device_tag(cursor: &mut BoundedCursor<'_>) -> Outcome {
    let sub = cursor.take_u8() % 2;
    let bytes = cursor.rest();
    if sub == 0 {
        match decode_device_tag_v1(bytes) {
            Ok(tag) => {
                assert_eq!(
                    encode_device_tag_v1(&tag).as_deref(),
                    Ok(bytes),
                    "admitted 0x800f DeviceTagV1 must re-encode byte-for-byte"
                );
                Outcome::Admitted
            }
            Err(_) => Outcome::Rejected,
        }
    } else {
        match decode_device_tag_content_v1(bytes) {
            Ok(content) => {
                assert_eq!(
                    encode_device_tag_content_v1(&content).as_deref(),
                    Ok(bytes),
                    "admitted 0x800f DeviceTagContentV1 must re-encode byte-for-byte"
                );
                Outcome::Admitted
            }
            Err(_) => Outcome::Rejected,
        }
    }
}

fn fuzz_group_reinit(cursor: &mut BoundedCursor<'_>) -> Outcome {
    let sub = cursor.take_u8() % 4;
    let bytes = cursor.rest();
    match sub {
        0 => match decode_group_reinit_component_v1(bytes) {
            Ok(comp) => {
                assert_eq!(
                    encode_group_reinit_component_v1(&comp).as_deref(),
                    Ok(bytes),
                    "admitted 0x8010 GroupReInitComponentV1 must re-encode byte-for-byte"
                );
                match comp {
                    GroupReInitComponentV1::Origin(origin) => {
                        assert_eq!(decode_group_reinit_origin_v1(bytes), Ok(origin));
                        assert!(decode_reinit_leaf_proof_v1(bytes).is_err());
                    }
                    GroupReInitComponentV1::LeafProof(proof) => {
                        assert_eq!(decode_reinit_leaf_proof_v1(bytes), Ok(proof));
                        assert!(decode_group_reinit_origin_v1(bytes).is_err());
                    }
                }
                Outcome::Admitted
            }
            Err(_) => Outcome::Rejected,
        },
        1 => match decode_group_reinit_origin_v1(bytes) {
            Ok(origin) => {
                assert_eq!(
                    encode_group_reinit_origin_v1(&origin).as_deref(),
                    Ok(bytes),
                    "admitted 0x8010 GroupReInitOriginV1 must re-encode byte-for-byte"
                );
                assert!(decode_reinit_leaf_proof_v1(bytes).is_err());
                Outcome::Admitted
            }
            Err(_) => Outcome::Rejected,
        },
        2 => match decode_reinit_leaf_proof_v1(bytes) {
            Ok(proof) => {
                assert_eq!(
                    encode_reinit_leaf_proof_v1(&proof).as_deref(),
                    Ok(bytes),
                    "admitted 0x8010 ReInitLeafProofV1 must re-encode byte-for-byte"
                );
                assert!(decode_group_reinit_origin_v1(bytes).is_err());
                Outcome::Admitted
            }
            Err(_) => Outcome::Rejected,
        },
        _ => match decode_reinit_leaf_proof_content_v1(bytes) {
            Ok(content) => {
                assert_eq!(
                    encode_reinit_leaf_proof_content_v1(&content).as_deref(),
                    Ok(bytes),
                    "admitted 0x8010 ReInitLeafProofContentV1 must re-encode byte-for-byte"
                );
                assert!(reinit_leaf_proof_sign_content(&content).is_ok());
                Outcome::Admitted
            }
            Err(_) => Outcome::Rejected,
        },
    }
}

fn fuzz_account_identity_proof_v3(cursor: &mut BoundedCursor<'_>) -> Outcome {
    let sub = cursor.take_u8() % 3;
    let bytes = cursor.rest();
    match sub {
        0 => match decode_marmot_authorization_proof(bytes) {
            Ok(proof) => {
                assert_eq!(bytes.len(), MARMOT_AUTHORIZATION_PROOF_LEN);
                let reencoded =
                    encode_marmot_authorization_proof(&proof).expect("decoded auth proof encodes");
                assert_eq!(
                    reencoded.as_slice(),
                    bytes,
                    "admitted MarmotAuthorizationProof must re-encode byte-for-byte"
                );
                Outcome::Admitted
            }
            Err(_) => Outcome::Rejected,
        },
        1 => match decode_account_identity_proof_v3(bytes) {
            Ok(proof) => {
                assert_eq!(bytes.len(), ACCOUNT_IDENTITY_PROOF_V3_LEN);
                assert_eq!(
                    encode_account_identity_proof_v3(&proof).as_deref(),
                    Ok(bytes),
                    "admitted 0x8011 AccountIdentityProofV3 must re-encode byte-for-byte"
                );
                Outcome::Admitted
            }
            Err(_) => Outcome::Rejected,
        },
        _ => match decode_account_identity_proof_v3_tbs(bytes) {
            Ok(tbs) => {
                assert_eq!(
                    encode_account_identity_proof_v3_tbs(&tbs).as_deref(),
                    Ok(bytes),
                    "admitted 0x8011 AccountIdentityProofV3TBS must re-encode byte-for-byte"
                );
                Outcome::Admitted
            }
            Err(_) => Outcome::Rejected,
        },
    }
}

fn fuzz_leaf_instance(cursor: &mut BoundedCursor<'_>) -> Outcome {
    let sub = cursor.take_u8() % 2;
    let bytes = cursor.rest();
    if sub == 0 {
        match decode_leaf_instance_v1(bytes) {
            Ok(instance) => {
                assert_eq!(bytes.len(), LEAF_INSTANCE_ID_LEN);
                assert_ne!(bytes, &[0_u8; LEAF_INSTANCE_ID_LEN]);
                assert_eq!(encode_leaf_instance_v1(&instance), bytes);
                assert_eq!(LeafInstanceV1::from_hex(&instance.to_hex()), Ok(instance));
                Outcome::Admitted
            }
            Err(_) => Outcome::Rejected,
        }
    } else {
        let text = String::from_utf8_lossy(bytes);
        match LeafInstanceV1::from_hex(&text) {
            Ok(instance) => {
                assert_eq!(instance.to_hex(), text);
                assert_eq!(
                    decode_leaf_instance_v1(&encode_leaf_instance_v1(&instance)),
                    Ok(instance)
                );
                Outcome::Admitted
            }
            Err(_) => Outcome::Rejected,
        }
    }
}

fn fuzz_reinit_request_json(raw: &[u8]) -> Outcome {
    if validate_default_json_bounds(raw).is_err() {
        return Outcome::BoundsRejected;
    }
    let text = String::from_utf8_lossy(raw);
    match ReInitKeyPackageRequestV1::decode(&text) {
        Ok(req) => {
            assert!(req.validate().is_ok());
            assert_eq!(
                req.encode().ok().as_deref(),
                Some(text.as_ref()),
                "admitted kind-462 ReInitKeyPackageRequestV1 must be canonical JSON"
            );
            Outcome::Admitted
        }
        Err(_) => Outcome::Rejected,
    }
}

fn fuzz_reinit_offer(cursor: &mut BoundedCursor<'_>) -> Outcome {
    match cursor.take_u8() % 3 {
        0 => check_reinit_offer_binary(cursor.rest()),
        1 => {
            let text = String::from_utf8_lossy(cursor.rest());
            match ReInitKeyPackageOfferV1::decode_base64(&text) {
                Ok(offer) => {
                    assert_eq!(
                        offer.encode_base64().ok().as_deref(),
                        Some(text.as_ref()),
                        "admitted kind-463 base64 offer must re-encode canonically"
                    );
                    Outcome::Admitted
                }
                Err(_) => Outcome::Rejected,
            }
        }
        _ => {
            // Frame a 2048-byte-aligned candidate from input so mutations reach
            // inner version/varint/key_package/padding_len checks directly.
            let blocks = usize::from(cursor.take_u8() % 4) + 1;
            let mut framed = vec![0_u8; blocks * 2048];
            let rest = cursor.rest();
            let copy = rest.len().min(framed.len());
            framed[..copy].copy_from_slice(&rest[..copy]);
            check_reinit_offer_binary(&framed)
        }
    }
}

fn check_reinit_offer_binary(bytes: &[u8]) -> Outcome {
    match ReInitKeyPackageOfferV1::decode_binary(bytes) {
        Ok(offer) => {
            assert!(!bytes.is_empty() && bytes.len().is_multiple_of(2048));
            assert_eq!(
                offer.encode_binary().ok().as_deref(),
                Some(bytes),
                "admitted kind-463 binary offer must re-encode byte-for-byte"
            );
            let b64 = offer
                .encode_base64()
                .expect("admitted kind-463 offer encodes to base64");
            assert_eq!(
                ReInitKeyPackageOfferV1::decode_base64(&b64).ok().as_ref(),
                Some(&offer),
                "kind-463 base64 round-trip must match binary decode"
            );
            Outcome::Admitted
        }
        Err(_) => Outcome::Rejected,
    }
}
