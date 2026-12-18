//! Seam 7 fuzz target: NIP-19 and hex references taken from message content.
//!
//! `decode_reference` resolves the references hosts pass to public-event
//! previews (event context) and to identity lookups (identity context). Modes
//! 0 and 1 feed raw text. Mode 2 turns the input into a checksum-valid bech32
//! string under a NIP-19 prefix, so mutations reach the TLV decoder instead of
//! failing the checksum.

use nostr_directory::{
    ReferenceContext, ReferenceDecodeError, ReferenceTarget, account_id_hex_from_ref,
    decode_reference,
};

use crate::MAX_INPUT_BYTES;
use crate::cursor::BoundedCursor;

/// NIP-19 prefixes mode 2 encodes under, indexed by the input's second byte.
pub const HRPS: [&str; 8] = [
    "note",
    "nevent",
    "naddr",
    "nprofile",
    "npub",
    "nsec",
    "nrelay",
    "ncryptsec",
];

/// Longest bech32 string the decoders read; longer ones are rejected before
/// their payload is, so mode 2 caps each payload to fit.
const MAX_BECH32_CHARS: usize = 1023;

/// Largest payload whose encoding under `hrp` fits [`MAX_BECH32_CHARS`]: the
/// prefix, the `1` separator, five bits per data character, and a six-character
/// checksum.
pub fn max_encoded_payload(hrp: &str) -> usize {
    (MAX_BECH32_CHARS - hrp.len() - 1 - 6) * 5 / 8
}

/// Bounded entrypoint for Seam 7 (`nostr-directory` reference decoding).
pub fn fuzz_nip19_references(raw: &[u8]) {
    let mut cursor = BoundedCursor::new(&raw[..raw.len().min(MAX_INPUT_BYTES)]);
    let mode = cursor.take_u8();
    match mode % 3 {
        0 => check_event_context(&String::from_utf8_lossy(cursor.rest())),
        1 => check_identity_context(&String::from_utf8_lossy(cursor.rest())),
        _ => {
            let hrp = HRPS[usize::from(cursor.take_u8()) % HRPS.len()];
            let prefixed = cursor.take_bool();
            let rest = cursor.rest();
            let encoded = bech32_encode(hrp, &rest[..rest.len().min(max_encoded_payload(hrp))]);
            let reference = if prefixed {
                format!("nostr:{encoded}")
            } else {
                encoded
            };
            check_event_context(&reference);
            check_identity_context(&reference);
            if hrp == "nsec" {
                assert!(
                    decode_reference(&reference, ReferenceContext::Event).is_err(),
                    "a secret key never resolves as an event reference"
                );
            }
        }
    }
}

fn check_event_context(reference: &str) {
    if let Ok(decoded) = decode_reference(reference, ReferenceContext::Event) {
        assert!(
            !matches!(decoded.target, ReferenceTarget::Identity(_)),
            "the event context never resolves an identity"
        );
    }
}

fn check_identity_context(reference: &str) {
    let decoded = decode_reference(reference, ReferenceContext::Identity);
    match &decoded {
        Ok(decoded) => assert!(
            matches!(decoded.target, ReferenceTarget::Identity(_)),
            "the identity context resolves only identities"
        ),
        Err(error) => assert_ne!(
            *error,
            ReferenceDecodeError::SecretRejected,
            "the identity context folds secrets into Malformed"
        ),
    }
    let account = account_id_hex_from_ref(reference).ok();
    let expected = decoded.ok().map(|decoded| match decoded.target {
        ReferenceTarget::Identity(key) => key.to_hex(),
        _ => unreachable!("checked above"),
    });
    assert_eq!(
        account, expected,
        "account-id resolution agrees with the identity context"
    );
}

/// BIP-173 bech32 (not bech32m), as NIP-19 uses.
pub fn bech32_encode(hrp: &str, payload: &[u8]) -> String {
    const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let mut data = Vec::with_capacity(payload.len() * 8 / 5 + 7);
    let (mut acc, mut bits) = (0_u32, 0_u32);
    for &byte in payload {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            data.push(((acc >> bits) & 31) as u8);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        data.push(((acc << (5 - bits)) & 31) as u8);
    }
    let mut values: Vec<u8> = hrp.bytes().map(|b| b >> 5).collect();
    values.push(0);
    values.extend(hrp.bytes().map(|b| b & 31));
    values.extend(&data);
    values.extend([0; 6]);
    let checksum = bech32_polymod(&values) ^ 1;
    data.extend((0..6).map(|i| ((checksum >> (5 * (5 - i))) & 31) as u8));
    let mut out = String::with_capacity(hrp.len() + 1 + data.len());
    out.push_str(hrp);
    out.push('1');
    out.extend(data.iter().map(|&d| char::from(CHARSET[usize::from(d)])));
    out
}

fn bech32_polymod(values: &[u8]) -> u32 {
    const GENERATOR: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk = 1_u32;
    for &value in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(value);
        for (i, generator) in GENERATOR.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= generator;
            }
        }
    }
    chk
}
