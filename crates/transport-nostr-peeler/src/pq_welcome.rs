use cgka_traits::app_components::{
    NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519, NOSTR_WELCOME_WRAP_KEY_MLKEM768_X25519_ENC_LEN,
    NOSTR_WELCOME_WRAP_KEY_MLKEM768_X25519_PK_LEN, NostrWelcomeWrapKeyV1, decode_quic_varint,
    encode_quic_varint,
};
use cgka_traits::error::PeelerError;
use cgka_traits::peeler::{
    LocalWelcomeWrapKey, PQ_WELCOME_DELIVERY_KIND_PUBLISHED, PQ_WELCOME_DELIVERY_KIND_REINIT,
    PqWelcomeWrapTarget,
};
use cgka_traits::ratchet_tree_reference::{RatchetTreeReference, marmot_padded_len};
use hpke_rs::{Hpke, HpkePrivateKey, HpkePublicKey, Mode};
use hpke_rs_crypto::types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs_rust_crypto::HpkeRustCrypto;
use nostr::prelude::PublicKey;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub(crate) const MAX_KEY_PACKAGE_REF_LEN: usize = 64;

/// Version byte of the binary `MarmotPqWelcomeV1` outer Welcome envelope (`kind 442`).
pub const MARMOT_PQ_WELCOME_VERSION: u8 = 0x01;

/// ChaCha20-Poly1305 AEAD tag length in bytes inside `MarmotPqWelcomeV1`.
pub const MARMOT_PQ_WELCOME_AEAD_TAG_LEN: usize = 16;

/// Minimum padded inner plaintext length (`uint32_be(L)` + 32-byte minimum `marmot_padded_len` bucket).
pub const MARMOT_PQ_WELCOME_MIN_PLAIN_LEN: usize = 4 + 32;

/// Minimum decoded byte length of `MarmotPqWelcomeV1` for `kem_id = 0x647a` (`3 + 1120 + 52`).
pub const MARMOT_PQ_WELCOME_MIN_LEN_0X647A: usize = 3
    + NOSTR_WELCOME_WRAP_KEY_MLKEM768_X25519_ENC_LEN
    + MARMOT_PQ_WELCOME_MIN_PLAIN_LEN
    + MARMOT_PQ_WELCOME_AEAD_TAG_LEN;

const MARMOT_PQ_WELCOME_INFO_PREFIX: &[u8; 20] = b"marmot-pq-welcome-v1";
const MARMOT_PQ_WELCOME_INFO_LEN: usize = 120;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OpenedPqWelcome {
    pub bytes: Vec<u8>,
    pub ratchet_tree_reference: Option<RatchetTreeReference>,
    pub delivery_kind: u8,
    pub key_package_ref: Vec<u8>,
}

fn validate_delivery_kind(delivery_kind: u8) -> Result<(), &'static str> {
    match delivery_kind {
        PQ_WELCOME_DELIVERY_KIND_PUBLISHED | PQ_WELCOME_DELIVERY_KIND_REINIT => Ok(()),
        _ => Err("unsupported MarmotPqWelcomeV1 delivery_kind"),
    }
}

pub(crate) fn build_pq_welcome_hpke_info(
    kem_id: u16,
    delivery_kind: u8,
    recipient_secp_pk: &[u8; 32],
    wrap_pk: &[u8],
    key_package_ref: &[u8],
) -> [u8; MARMOT_PQ_WELCOME_INFO_LEN] {
    let mut info = [0_u8; MARMOT_PQ_WELCOME_INFO_LEN];
    info[..20].copy_from_slice(MARMOT_PQ_WELCOME_INFO_PREFIX);
    info[20] = MARMOT_PQ_WELCOME_VERSION;
    info[21..23].copy_from_slice(&kem_id.to_be_bytes());
    info[23] = delivery_kind;
    info[24..56].copy_from_slice(recipient_secp_pk);
    info[56..88].copy_from_slice(&Sha256::digest(wrap_pk));
    info[88..120].copy_from_slice(&Sha256::digest(key_package_ref));
    info
}

pub(crate) fn encode_pq_welcome_payload_v1(
    mls_welcome: &[u8],
    ratchet_tree: Option<&RatchetTreeReference>,
) -> Result<Zeroizing<Vec<u8>>, PeelerError> {
    if mls_welcome.is_empty() || u32::try_from(mls_welcome.len()).is_err() {
        return Err(PeelerError::WrapFailed(
            "pq welcome mls_welcome length out of range".into(),
        ));
    }
    let mut payload = Zeroizing::new(Vec::new());
    encode_quic_varint(mls_welcome.len() as u64, &mut payload)
        .map_err(|err| PeelerError::WrapFailed(format!("pq welcome varint encode: {err}")))?;
    payload.extend_from_slice(mls_welcome);
    match ratchet_tree {
        None => payload.push(0x00),
        Some(reference) => {
            payload.push(0x01);
            reference
                .encode_binary_v1(&mut payload)
                .map_err(|err| PeelerError::WrapFailed(format!("pq welcome tree encode: {err}")))?;
        }
    }
    Ok(payload)
}

pub(crate) fn encode_padded_pq_welcome_plain_v1(
    mls_welcome: &[u8],
    ratchet_tree: Option<&RatchetTreeReference>,
) -> Result<Zeroizing<Vec<u8>>, PeelerError> {
    let payload = encode_pq_welcome_payload_v1(mls_welcome, ratchet_tree)?;
    let unpadded_len = u32::try_from(payload.len())
        .map_err(|_| PeelerError::WrapFailed("pq welcome payload exceeds u32".into()))?;
    let padded_len = marmot_padded_len(payload.len())
        .map_err(|err| PeelerError::WrapFailed(format!("pq welcome padded_len: {err}")))?;
    let mut plain = Zeroizing::new(Vec::with_capacity(4 + padded_len));
    plain.extend_from_slice(&unpadded_len.to_be_bytes());
    plain.extend_from_slice(&payload);
    plain.resize(4 + padded_len, 0x00);
    Ok(plain)
}

pub(crate) fn decode_padded_pq_welcome_payload_v1(
    plain: &[u8],
) -> Result<(Vec<u8>, Option<RatchetTreeReference>), PeelerError> {
    if plain.len() < MARMOT_PQ_WELCOME_MIN_PLAIN_LEN {
        return Err(PeelerError::Malformed(
            "pq welcome plaintext shorter than 36 bytes".into(),
        ));
    }
    let l = u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]) as usize;
    if l == 0 || l > plain.len() - 4 {
        return Err(PeelerError::Malformed(
            "pq welcome inner length prefix out of bounds".into(),
        ));
    }
    let expected_padded = marmot_padded_len(l)
        .map_err(|err| PeelerError::Malformed(format!("pq welcome padded_len: {err}")))?;
    let expected_plain_len = 4usize
        .checked_add(expected_padded)
        .ok_or_else(|| PeelerError::Malformed("pq welcome plain length overflow".into()))?;
    if plain.len() != expected_plain_len {
        return Err(PeelerError::Malformed(
            "pq welcome plaintext length does not match bucket padding".into(),
        ));
    }
    if plain[4 + l..].iter().any(|&byte| byte != 0x00) {
        return Err(PeelerError::Malformed(
            "pq welcome plaintext contains non-zero trailing padding".into(),
        ));
    }

    let payload = &plain[4..4 + l];
    let (mls_len_u64, prefix_len) = decode_quic_varint(payload)
        .map_err(|err| PeelerError::Malformed(format!("pq welcome payload varint: {err}")))?;
    if mls_len_u64 == 0 || mls_len_u64 > u32::MAX as u64 {
        return Err(PeelerError::Malformed(
            "pq welcome mls_welcome length out of range".into(),
        ));
    }
    let mls_len = usize::try_from(mls_len_u64)
        .map_err(|_| PeelerError::Malformed("pq welcome mls_welcome length overflow".into()))?;
    let rest = payload
        .get(prefix_len..)
        .ok_or_else(|| PeelerError::Malformed("pq welcome payload truncated".into()))?;
    if rest.len() < mls_len {
        return Err(PeelerError::Malformed(
            "pq welcome mls_welcome bytes truncated".into(),
        ));
    }
    let mls_welcome = rest[..mls_len].to_vec();
    let rest = &rest[mls_len..];
    let (&has_ratchet_tree, tail) = rest
        .split_first()
        .ok_or_else(|| PeelerError::Malformed("pq welcome missing has_ratchet_tree flag".into()))?;
    let (ratchet_tree_reference, remaining) = match has_ratchet_tree {
        0x00 => (None, tail),
        0x01 => {
            let mut cursor = tail;
            let reference = RatchetTreeReference::decode_binary_v1(&mut cursor).map_err(|err| {
                PeelerError::Malformed(format!("pq welcome ratchet_tree decode: {err}"))
            })?;
            (Some(reference), cursor)
        }
        _ => {
            return Err(PeelerError::Malformed(
                "pq welcome has_ratchet_tree must be 0 or 1".into(),
            ));
        }
    };
    if !remaining.is_empty() {
        return Err(PeelerError::Malformed(
            "pq welcome payload has trailing bytes".into(),
        ));
    }
    Ok((mls_welcome, ratchet_tree_reference))
}

/// Exact encoded binary byte length of `MarmotPqWelcomeV1` for the given payload sizes.
pub fn pq_welcome_v1_encoded_len(
    mls_welcome_len: usize,
    ratchet_tree: Option<&RatchetTreeReference>,
) -> Result<usize, PeelerError> {
    if mls_welcome_len == 0 || u32::try_from(mls_welcome_len).is_err() {
        return Err(PeelerError::WrapFailed(
            "pq welcome mls_welcome length out of range".into(),
        ));
    }
    let mut prefix_and_tree = Vec::new();
    encode_quic_varint(mls_welcome_len as u64, &mut prefix_and_tree)
        .map_err(|err| PeelerError::WrapFailed(format!("pq welcome varint encode: {err}")))?;
    let varint_len = prefix_and_tree.len();
    prefix_and_tree.clear();
    if let Some(reference) = ratchet_tree {
        reference
            .encode_binary_v1(&mut prefix_and_tree)
            .map_err(|err| PeelerError::WrapFailed(format!("pq welcome tree encode: {err}")))?;
    }
    let payload_len = varint_len
        .checked_add(mls_welcome_len)
        .and_then(|n| n.checked_add(1))
        .and_then(|n| n.checked_add(prefix_and_tree.len()))
        .ok_or_else(|| PeelerError::WrapFailed("pq welcome payload length overflow".into()))?;
    if u32::try_from(payload_len).is_err() {
        return Err(PeelerError::WrapFailed(
            "pq welcome payload exceeds u32".into(),
        ));
    }
    let padded_len = marmot_padded_len(payload_len)
        .map_err(|err| PeelerError::WrapFailed(format!("pq welcome padded_len: {err}")))?;
    3usize
        .checked_add(NOSTR_WELCOME_WRAP_KEY_MLKEM768_X25519_ENC_LEN)
        .and_then(|n| n.checked_add(4))
        .and_then(|n| n.checked_add(padded_len))
        .and_then(|n| n.checked_add(MARMOT_PQ_WELCOME_AEAD_TAG_LEN))
        .ok_or_else(|| PeelerError::WrapFailed("pq welcome envelope length overflow".into()))
}

pub(crate) fn validate_wrap_target(target: &PqWelcomeWrapTarget) -> Result<(), PeelerError> {
    validate_delivery_kind(target.delivery_kind)
        .map_err(|err| PeelerError::WrapFailed(err.into()))?;
    if target.key_package_ref.is_empty() || target.key_package_ref.len() > MAX_KEY_PACKAGE_REF_LEN {
        return Err(PeelerError::WrapFailed(
            "pq welcome target key_package_ref length invalid".into(),
        ));
    }
    NostrWelcomeWrapKeyV1::new(target.kem_id, target.wrap_pk.clone())
        .map_err(|err| PeelerError::WrapFailed(format!("invalid 0x8014 wrap_pk: {err}")))?;
    Ok(())
}

/// Seals `mls_welcome` (and optional `ratchet_tree`) into binary `MarmotPqWelcomeV1`
/// using RFC 9180 HPKE Base Mode `(0x647a, HKDF-SHA384, ChaCha20Poly1305)`.
pub fn seal_pq_welcome_v1(
    recipient: &PublicKey,
    target: &PqWelcomeWrapTarget,
    mls_welcome: &[u8],
    ratchet_tree: Option<&RatchetTreeReference>,
) -> Result<Vec<u8>, PeelerError> {
    validate_wrap_target(target)?;
    let plain = encode_padded_pq_welcome_plain_v1(mls_welcome, ratchet_tree)?;
    let recipient_secp_pk = recipient.to_bytes();
    let info = build_pq_welcome_hpke_info(
        target.kem_id,
        target.delivery_kind,
        &recipient_secp_pk,
        &target.wrap_pk,
        &target.key_package_ref,
    );
    let mut hpke = Hpke::<HpkeRustCrypto>::try_new(
        Mode::Base,
        KemAlgorithm::XWingDraft06,
        KdfAlgorithm::HkdfSha384,
        AeadAlgorithm::ChaCha20Poly1305,
    )
    .map_err(|err| PeelerError::WrapFailed(format!("pq welcome hpke init: {err:?}")))?;
    let pk_r = HpkePublicKey::new(target.wrap_pk.clone());
    let (enc, ciphertext) = hpke
        .seal(&pk_r, &info, &[], &plain, None, None, None)
        .map_err(|err| PeelerError::WrapFailed(format!("pq welcome hpke seal: {err:?}")))?;
    if enc.len() != NOSTR_WELCOME_WRAP_KEY_MLKEM768_X25519_ENC_LEN {
        return Err(PeelerError::WrapFailed(format!(
            "unexpected HPKE enc length {} for 0x647a",
            enc.len()
        )));
    }
    let mut out = Vec::with_capacity(3 + enc.len() + ciphertext.len());
    out.push(MARMOT_PQ_WELCOME_VERSION);
    out.extend_from_slice(&target.kem_id.to_be_bytes());
    out.extend_from_slice(&enc);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub(crate) struct ParsedPqWelcomeEnvelope<'a> {
    kem_id: u16,
    enc: &'a [u8],
    ciphertext: &'a [u8],
}

/// Validates a decoded `MarmotPqWelcomeV1` binary envelope's header and minimum
/// length before any wrap-key lookup runs.
pub(crate) fn parse_pq_welcome_v1_envelope<'a>(
    envelope: &'a [u8],
) -> Result<ParsedPqWelcomeEnvelope<'a>, PeelerError> {
    if envelope.len() < 3 {
        return Err(PeelerError::Malformed(
            "MarmotPqWelcomeV1 truncated header".into(),
        ));
    }
    if envelope[0] != MARMOT_PQ_WELCOME_VERSION {
        return Err(PeelerError::Malformed(format!(
            "unsupported MarmotPqWelcomeV1 version 0x{:02x}",
            envelope[0]
        )));
    }
    let kem_id = u16::from_be_bytes([envelope[1], envelope[2]]);
    if kem_id != NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519 {
        return Err(PeelerError::Malformed(format!(
            "unsupported MarmotPqWelcomeV1 kem_id 0x{kem_id:04x}"
        )));
    }
    if envelope.len() < MARMOT_PQ_WELCOME_MIN_LEN_0X647A {
        return Err(PeelerError::Malformed(format!(
            "MarmotPqWelcomeV1 truncated for 0x647a: {} bytes < {MARMOT_PQ_WELCOME_MIN_LEN_0X647A}",
            envelope.len()
        )));
    }
    Ok(ParsedPqWelcomeEnvelope {
        kem_id,
        enc: &envelope[3..3 + NOSTR_WELCOME_WRAP_KEY_MLKEM768_X25519_ENC_LEN],
        ciphertext: &envelope[3 + NOSTR_WELCOME_WRAP_KEY_MLKEM768_X25519_ENC_LEN..],
    })
}

/// Validates and trial-decapsulates a decoded `MarmotPqWelcomeV1` binary envelope
/// against the caller's locally retained unexpired `0x8014` wrap keys.
#[cfg(test)]
pub(crate) fn try_open_pq_welcome_v1(
    recipient: &PublicKey,
    envelope: &[u8],
    wrap_keys: &[LocalWelcomeWrapKey],
    now: cgka_traits::Timestamp,
) -> Result<OpenedPqWelcome, PeelerError> {
    let parsed = parse_pq_welcome_v1_envelope(envelope)?;
    try_open_parsed_pq_welcome_v1(recipient, parsed, wrap_keys, now)
}

/// Trial-decapsulates a pre-validated `MarmotPqWelcomeV1` envelope against the
/// caller's locally retained unexpired `0x8014` wrap keys.
pub(crate) fn try_open_parsed_pq_welcome_v1(
    recipient: &PublicKey,
    parsed: ParsedPqWelcomeEnvelope<'_>,
    wrap_keys: &[LocalWelcomeWrapKey],
    now: cgka_traits::Timestamp,
) -> Result<OpenedPqWelcome, PeelerError> {
    let ParsedPqWelcomeEnvelope {
        kem_id,
        enc,
        ciphertext,
    } = parsed;
    let recipient_secp_pk = recipient.to_bytes();

    let hpke = Hpke::<HpkeRustCrypto>::try_new(
        Mode::Base,
        KemAlgorithm::XWingDraft06,
        KdfAlgorithm::HkdfSha384,
        AeadAlgorithm::ChaCha20Poly1305,
    )
    .map_err(|err| PeelerError::Malformed(format!("pq welcome hpke init: {err:?}")))?;

    let mut opened: Option<(&LocalWelcomeWrapKey, Zeroizing<Vec<u8>>)> = None;
    for candidate in wrap_keys {
        if candidate.kem_id != kem_id
            || validate_delivery_kind(candidate.delivery_kind).is_err()
            || candidate
                .not_after
                .is_some_and(|not_after| now >= not_after)
            || candidate.wrap_pk.len() != NOSTR_WELCOME_WRAP_KEY_MLKEM768_X25519_PK_LEN
            || candidate.key_package_ref.is_empty()
            || candidate.key_package_ref.len() > MAX_KEY_PACKAGE_REF_LEN
        {
            continue;
        }
        let info = build_pq_welcome_hpke_info(
            kem_id,
            candidate.delivery_kind,
            &recipient_secp_pk,
            &candidate.wrap_pk,
            &candidate.key_package_ref,
        );
        let sk_r = HpkePrivateKey::new(candidate.wrap_sk.as_slice().to_vec());
        if let Ok(plain) = hpke.open(enc, &sk_r, &info, &[], ciphertext, None, None, None) {
            opened = Some((candidate, Zeroizing::new(plain)));
            break;
        }
    }

    let Some((matched, plain)) = opened else {
        return Err(PeelerError::NotAddressedToThisDevice);
    };

    let (bytes, ratchet_tree_reference) = decode_padded_pq_welcome_payload_v1(&plain)?;
    Ok(OpenedPqWelcome {
        bytes,
        ratchet_tree_reference,
        delivery_kind: matched.delivery_kind,
        key_package_ref: matched.key_package_ref.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cgka_traits::ratchet_tree_reference::RatchetTreeLocator;
    use nostr::prelude::Keys;

    fn generate_wrap_keypair(
        seed: [u8; 32],
        key_package_ref: Vec<u8>,
        delivery_kind: u8,
    ) -> (PqWelcomeWrapTarget, LocalWelcomeWrapKey) {
        let hpke = Hpke::<HpkeRustCrypto>::try_new(
            Mode::Base,
            KemAlgorithm::XWingDraft06,
            KdfAlgorithm::HkdfSha384,
            AeadAlgorithm::ChaCha20Poly1305,
        )
        .unwrap();
        let (sk, pk) = hpke.derive_key_pair(&seed).unwrap().into_keys();
        let wrap_pk = pk.as_slice().to_vec();
        let target = PqWelcomeWrapTarget {
            kem_id: NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519,
            wrap_pk: wrap_pk.clone(),
            key_package_ref: key_package_ref.clone(),
            delivery_kind,
        };
        let local = LocalWelcomeWrapKey {
            key_package_ref,
            kem_id: NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519,
            wrap_pk,
            wrap_sk: Zeroizing::new(sk.as_slice().to_vec()),
            created_at: cgka_traits::Timestamp(1_700_000_000),
            not_after: None,
            delivery_kind,
        };
        (target, local)
    }

    #[test]
    fn spec_vectors_match_framing_payload_and_hpke_info_sha256() {
        let recipient_secp_pk = [0x22_u8; 32];
        let wrap_pk = vec![0x01_u8; 1216];
        let key_package_ref = vec![0x33_u8; 48];
        let delivery_kind = PQ_WELCOME_DELIVERY_KIND_PUBLISHED;
        let mls_welcome = hex::decode("00010003abcd").unwrap();

        assert_eq!(
            hex::encode(Sha256::digest(&wrap_pk)),
            "5190abd8de618d6e6a84b1b94fb9db5119e3d5e78a3a9aff47f0b6c420809933"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&key_package_ref)),
            "f8300e97ac14843c50965f2334e0ef11e743565f780386a69b7cff9fa7886888"
        );

        let info = build_pq_welcome_hpke_info(
            NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519,
            delivery_kind,
            &recipient_secp_pk,
            &wrap_pk,
            &key_package_ref,
        );
        assert_eq!(info.len(), 120);
        assert_eq!(
            hex::encode(Sha256::digest(info)),
            "edef5fd120c5ff5e50c6e39cf576430ddfd522841ebfc3526c0b521db52d9810"
        );

        let payload = encode_pq_welcome_payload_v1(&mls_welcome, None).unwrap();
        assert_eq!(hex::encode(&*payload), "0600010003abcd00");

        let plain = encode_padded_pq_welcome_plain_v1(&mls_welcome, None).unwrap();
        assert_eq!(plain.len(), 36);
        assert_eq!(
            hex::encode(Sha256::digest(&*plain)),
            "956a8fbfd5446c460eec3d98e68a07aae1e508fafae411dbd3f1163aeb0d7cbc"
        );

        assert_eq!(
            pq_welcome_v1_encoded_len(mls_welcome.len(), None).unwrap(),
            MARMOT_PQ_WELCOME_MIN_LEN_0X647A
        );
    }

    #[test]
    fn kem_0x647a_matches_draft_ietf_hpke_pq_kat_and_deterministic_open() {
        let ikm_r = hex::decode("c8575d137deab99ac98fb0873048c83c3a1f47ef5b409f609c0ca652f58c83e0")
            .unwrap();
        let hpke = Hpke::<HpkeRustCrypto>::try_new(
            Mode::Base,
            KemAlgorithm::XWingDraft06,
            KdfAlgorithm::HkdfSha384,
            AeadAlgorithm::ChaCha20Poly1305,
        )
        .unwrap();
        let (sk_r, pk_r) = hpke.derive_key_pair(&ikm_r).unwrap().into_keys();
        assert_eq!(
            hex::encode(sk_r.as_slice()),
            "b6bfa0299b955e85224df2e468f29eeab377ff3b96d4462b39447a22d32b91be"
        );
        assert_eq!(
            hex::encode(Sha256::digest(pk_r.as_slice())),
            "ad42b3d8669605eb351273b945e2f4bfe62986517b411e606c225d96d4de9099"
        );

        let recipient = Keys::generate().public_key();
        let key_package_ref = vec![0x33_u8; 48];
        let mls_welcome = hex::decode("00010003abcd").unwrap();
        let target = PqWelcomeWrapTarget {
            kem_id: NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519,
            wrap_pk: pk_r.as_slice().to_vec(),
            key_package_ref: key_package_ref.clone(),
            delivery_kind: PQ_WELCOME_DELIVERY_KIND_PUBLISHED,
        };
        let local = LocalWelcomeWrapKey {
            key_package_ref,
            kem_id: NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519,
            delivery_kind: PQ_WELCOME_DELIVERY_KIND_PUBLISHED,
            wrap_pk: pk_r.as_slice().to_vec(),
            wrap_sk: Zeroizing::new(sk_r.as_slice().to_vec()),
            created_at: cgka_traits::Timestamp(1_700_000_000),
            not_after: Some(cgka_traits::Timestamp(1_800_000_000)),
        };
        let sealed = seal_pq_welcome_v1(&recipient, &target, &mls_welcome, None).unwrap();
        let opened = try_open_pq_welcome_v1(
            &recipient,
            &sealed,
            &[local],
            cgka_traits::Timestamp(1_700_000_001),
        )
        .unwrap();
        assert_eq!(opened.bytes, mls_welcome);
        assert_eq!(opened.delivery_kind, PQ_WELCOME_DELIVERY_KIND_PUBLISHED);
    }

    #[test]
    fn seal_open_round_trip_both_delivery_kinds_and_ratchet_tree_binding() {
        let recipient = Keys::generate().public_key();
        let other_recipient = Keys::generate().public_key();
        let sha = [0x42_u8; 32];
        let reference = RatchetTreeReference {
            version: 1,
            blob_sha256: sha,
            blob_size: 256,
            available_until: 1_900_000_000,
            locators: vec![
                RatchetTreeLocator::canonical_blossom_v1("https://b1.example", &sha).unwrap(),
            ],
        };

        let (pub_target, pub_local) = generate_wrap_keypair(
            [0x11; 32],
            vec![0xaa; 48],
            PQ_WELCOME_DELIVERY_KIND_PUBLISHED,
        );
        let (reinit_target, mut reinit_local) =
            generate_wrap_keypair([0x22; 32], vec![0xbb; 48], PQ_WELCOME_DELIVERY_KIND_REINIT);

        let mls_bytes = vec![0x5a_u8; 77];
        let env_pub = seal_pq_welcome_v1(&recipient, &pub_target, &mls_bytes, None).unwrap();
        assert_eq!(
            env_pub.len(),
            pq_welcome_v1_encoded_len(mls_bytes.len(), None).unwrap()
        );
        let now = cgka_traits::Timestamp(1_700_000_000);
        let opened = try_open_pq_welcome_v1(
            &recipient,
            &env_pub,
            &[reinit_local.clone(), pub_local.clone()],
            now,
        )
        .unwrap();
        assert_eq!(opened.bytes, mls_bytes);
        assert_eq!(opened.ratchet_tree_reference, None);
        assert_eq!(opened.delivery_kind, PQ_WELCOME_DELIVERY_KIND_PUBLISHED);
        assert_eq!(opened.key_package_ref, pub_local.key_package_ref);

        // Expired wrap key (`now >= not_after`) is skipped cleanly; succeeds 1s prior.
        let mut expiring_pub = pub_local.clone();
        expiring_pub.not_after = Some(now);
        assert!(
            try_open_pq_welcome_v1(
                &recipient,
                &env_pub,
                &[expiring_pub.clone()],
                cgka_traits::Timestamp(now.0 - 1),
            )
            .is_ok()
        );
        assert!(matches!(
            try_open_pq_welcome_v1(&recipient, &env_pub, &[expiring_pub.clone()], now),
            Err(PeelerError::NotAddressedToThisDevice)
        ));
        assert!(matches!(
            try_open_pq_welcome_v1(
                &recipient,
                &env_pub,
                &[expiring_pub],
                cgka_traits::Timestamp(now.0 + 1),
            ),
            Err(PeelerError::NotAddressedToThisDevice)
        ));

        // delivery_kind = 2 with RatchetTreeReferenceV1 round-trips and cross-kind fails.
        let env_reinit =
            seal_pq_welcome_v1(&recipient, &reinit_target, &mls_bytes, Some(&reference)).unwrap();
        assert_eq!(
            env_reinit.len(),
            pq_welcome_v1_encoded_len(mls_bytes.len(), Some(&reference)).unwrap()
        );
        let opened_reinit = try_open_pq_welcome_v1(
            &recipient,
            &env_reinit,
            &[pub_local.clone(), reinit_local.clone()],
            now,
        )
        .unwrap();
        assert_eq!(opened_reinit.bytes, mls_bytes);
        assert_eq!(
            opened_reinit.ratchet_tree_reference.as_ref(),
            Some(&reference)
        );
        assert_eq!(opened_reinit.delivery_kind, PQ_WELCOME_DELIVERY_KIND_REINIT);
        assert_eq!(opened_reinit.key_package_ref, reinit_local.key_package_ref);

        // Wrong recipient secp pubkey -> NotAddressedToThisDevice.
        assert!(matches!(
            try_open_pq_welcome_v1(&other_recipient, &env_reinit, &[reinit_local.clone()], now),
            Err(PeelerError::NotAddressedToThisDevice)
        ));

        // Cross-delivery_kind (bound to 1 instead of 2) -> NotAddressedToThisDevice.
        reinit_local.delivery_kind = PQ_WELCOME_DELIVERY_KIND_PUBLISHED;
        assert!(matches!(
            try_open_pq_welcome_v1(&recipient, &env_reinit, &[reinit_local.clone()], now),
            Err(PeelerError::NotAddressedToThisDevice)
        ));

        // Wrong KeyPackageRef binding -> NotAddressedToThisDevice.
        reinit_local.delivery_kind = PQ_WELCOME_DELIVERY_KIND_REINIT;
        reinit_local.key_package_ref = vec![0xcc; 48];
        assert!(matches!(
            try_open_pq_welcome_v1(&recipient, &env_reinit, &[reinit_local], now),
            Err(PeelerError::NotAddressedToThisDevice)
        ));
    }

    #[test]
    fn seal_rejects_malformed_wrap_key_and_open_rejects_bad_framing_or_padding() {
        let recipient = Keys::generate().public_key();
        let (mut bad_target, local) = generate_wrap_keypair(
            [0x33; 32],
            vec![0xdd; 48],
            PQ_WELCOME_DELIVERY_KIND_PUBLISHED,
        );
        // Zero out X25519 low-order suffix -> rejected by validate_wrap_target.
        bad_target.wrap_pk[1184..].fill(0x00);
        assert!(matches!(
            seal_pq_welcome_v1(&recipient, &bad_target, b"hello", None),
            Err(PeelerError::WrapFailed(_))
        ));

        let now = cgka_traits::Timestamp(1_700_000_000);
        // Truncated / bad header returns Malformed even with empty wrap_keys.
        assert!(matches!(
            try_open_pq_welcome_v1(&recipient, &[0x01, 0x64], &[], now),
            Err(PeelerError::Malformed(_))
        ));
        let mut wrong_ver = vec![0_u8; MARMOT_PQ_WELCOME_MIN_LEN_0X647A];
        wrong_ver[0] = 0x02;
        wrong_ver[1..3].copy_from_slice(&0x647a_u16.to_be_bytes());
        assert!(matches!(
            try_open_pq_welcome_v1(&recipient, &wrong_ver, &[], now),
            Err(PeelerError::Malformed(_))
        ));

        // Decrypted plaintext with non-zero trailing padding byte rejects as Malformed.
        let mut bad_plain = encode_padded_pq_welcome_plain_v1(b"hi", None).unwrap();
        *bad_plain.last_mut().unwrap() = 0x01;
        let mut hpke = Hpke::<HpkeRustCrypto>::try_new(
            Mode::Base,
            KemAlgorithm::XWingDraft06,
            KdfAlgorithm::HkdfSha384,
            AeadAlgorithm::ChaCha20Poly1305,
        )
        .unwrap();
        let info = build_pq_welcome_hpke_info(
            NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519,
            PQ_WELCOME_DELIVERY_KIND_PUBLISHED,
            &recipient.to_bytes(),
            &local.wrap_pk,
            &local.key_package_ref,
        );
        let pk_r = HpkePublicKey::new(local.wrap_pk.clone());
        let (enc, ct) = hpke
            .seal(&pk_r, &info, &[], &bad_plain, None, None, None)
            .unwrap();
        let mut forged_env = vec![MARMOT_PQ_WELCOME_VERSION];
        forged_env.extend_from_slice(&NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519.to_be_bytes());
        forged_env.extend_from_slice(&enc);
        forged_env.extend_from_slice(&ct);
        assert!(matches!(
            try_open_pq_welcome_v1(&recipient, &forged_env, &[local], now),
            Err(PeelerError::Malformed(_))
        ));
    }
}
