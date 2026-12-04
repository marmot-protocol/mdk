//! Seam 3 fuzz target: `marmot-app` encrypted-media `imeta` parsing and
//! `decode_received_event` boundary.

use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent, canonical_event_id};
use cgka_traits::types::GroupId;
use marmot_app::{
    EncryptedMediaVersion, MediaAttachmentOutcome, MediaAttachmentReference, decode_received_event,
    media_attachment_from_imeta_tag, media_attachment_outcomes_from_media_json,
    media_attachment_outcomes_from_tags, parse_media_attachment,
};

use crate::cursor::BoundedCursor;
use crate::json_bounds::validate_default_json_bounds;
use crate::{MAX_COLLECTION_ELEMENTS, MAX_INPUT_BYTES};

/// Bounded entrypoint for Seam 3 (`marmot-app` media/event parsing).
pub fn fuzz_marmot_media_events(raw: &[u8]) {
    let mut cursor = BoundedCursor::new(&raw[..raw.len().min(MAX_INPUT_BYTES)]);
    match cursor.take_u8() % 3 {
        0 => fuzz_imeta_single_tag_and_roundtrip(&mut cursor),
        1 => fuzz_media_outcomes_tags_and_json_parity(&mut cursor),
        _ => fuzz_decode_received_event(&mut cursor),
    }
}

pub(crate) fn build_fuzzed_tag(cursor: &mut BoundedCursor<'_>) -> Vec<String> {
    if cursor.take_u8().is_multiple_of(4) {
        let len = cursor.take_collection_len(12);
        return (0..len).map(|_| cursor.take_string(128)).collect();
    }

    let mut tag = Vec::with_capacity(12);
    tag.push(if cursor.take_u8().is_multiple_of(8) {
        cursor.take_string(16)
    } else {
        "imeta".to_owned()
    });

    let use_v2 = cursor.take_bool();
    let v_str = match cursor.take_u8() % 5 {
        0 => None,
        1 => Some("v mip04-v2".to_owned()),
        2 => Some(format!("v {}", cursor.take_string(32))),
        _ => Some(format!(
            "v {}",
            if use_v2 {
                "encrypted-media-v2"
            } else {
                "encrypted-media-v1"
            }
        )),
    };
    if let Some(v) = v_str {
        tag.push(v);
    }

    let cipher_hex = cursor.take_maybe_hex(32);
    let plain_hex = cursor.take_maybe_hex(32);
    let nonce_hex = cursor.take_maybe_hex(12);
    let suffix_hex = if cursor.take_u8().is_multiple_of(5) {
        cursor.take_maybe_hex(32)
    } else {
        cipher_hex.clone()
    };

    let loc_count = cursor.take_collection_len(4).max(1);
    for idx in 0..loc_count {
        match cursor.take_u8() % 4 {
            0 => tag.push(format!(
                "locator blossom-v1 https://media.example/{suffix_hex}.bin"
            )),
            1 => tag.push(format!(
                "locator mirror-v{idx} https://mirror.example/{idx}"
            )),
            2 => tag.push(format!("locator {}", cursor.take_string(48))),
            _ => tag.push(cursor.take_string(48)),
        }
    }

    if !cursor.take_u8().is_multiple_of(6) {
        tag.push(format!("ciphertext_sha256 {cipher_hex}"));
    }
    if !cursor.take_u8().is_multiple_of(6) {
        tag.push(format!("plaintext_sha256 {plain_hex}"));
    }
    if !cursor.take_u8().is_multiple_of(6) {
        tag.push(format!("nonce {nonce_hex}"));
    }
    if !cursor.take_u8().is_multiple_of(6) {
        let mime = match cursor.take_u8() % 4 {
            0 => "image/png".to_owned(),
            1 => "Image/PNG".to_owned(),
            2 => "application/pdf".to_owned(),
            _ => cursor.take_string(48),
        };
        tag.push(format!("m {mime}"));
    }
    if !cursor.take_u8().is_multiple_of(6) {
        let name = if cursor.take_bool() {
            "diagram.png".to_owned()
        } else {
            cursor.take_string(64)
        };
        tag.push(format!("filename {name}"));
    }
    if cursor.take_bool() {
        tag.push(format!("dim {}", cursor.take_string(24)));
    }
    if cursor.take_bool() {
        tag.push(format!("thumbhash {}", cursor.take_string(48)));
    }
    if cursor.take_u8().is_multiple_of(8) {
        tag.push("blurhash LEHV6nWB2yk8pyo0adR*.7kCMdnj".to_owned());
    }
    if cursor.take_u8().is_multiple_of(6) && !tag.is_empty() {
        // Occasionally inject duplicate field.
        let dup_idx = cursor.take_len(tag.len().saturating_sub(1));
        if dup_idx > 0 {
            let dup = tag[dup_idx].clone();
            tag.push(dup);
        }
    }
    if tag.len() > MAX_COLLECTION_ELEMENTS {
        tag.truncate(MAX_COLLECTION_ELEMENTS);
    }
    tag
}

fn fuzz_imeta_single_tag_and_roundtrip(cursor: &mut BoundedCursor<'_>) {
    let source_epoch = cursor.take_u64();
    let allow_loopback = cursor.take_bool();
    let tag = build_fuzzed_tag(cursor);

    let typed = parse_media_attachment(&tag, Some(source_epoch), allow_loopback);
    let wrapped = media_attachment_from_imeta_tag(&tag, Some(source_epoch), allow_loopback);

    match (&typed, &wrapped) {
        (Ok(left), Ok(right)) => {
            assert_eq!(left, right);
            assert_eq!(left.source_epoch, source_epoch);
            verify_canonical_roundtrip(left, allow_loopback);
        }
        (Err(_), Err(_)) => {}
        _ => panic!("parse_media_attachment and media_attachment_from_imeta_tag diverged"),
    }
}

fn verify_canonical_roundtrip(reference: &MediaAttachmentReference, allow_loopback: bool) {
    let version = EncryptedMediaVersion::parse(&reference.version)
        .expect("accepted reference carries supported version");
    let wrong_version = match version {
        EncryptedMediaVersion::V1 => EncryptedMediaVersion::V2,
        EncryptedMediaVersion::V2 => EncryptedMediaVersion::V1,
    };
    let allowed_kinds: Vec<String> = reference
        .locators
        .iter()
        .map(|loc| loc.kind.clone())
        .collect();

    assert!(
        reference
            .build_imeta_tag(wrong_version, &allowed_kinds, allow_loopback)
            .is_err(),
        "version smuggling across V1/V2 must fail closed"
    );

    if let Ok(rebuilt) = reference.build_imeta_tag(version, &allowed_kinds, allow_loopback) {
        let reparsed =
            parse_media_attachment(&rebuilt, Some(reference.source_epoch), allow_loopback)
                .expect("canonically built imeta tag must re-parse cleanly");
        assert_eq!(&reparsed, reference);
        let rebuilt_twice = reparsed
            .build_imeta_tag(version, &allowed_kinds, allow_loopback)
            .expect("idempotent outbound tag build");
        assert_eq!(rebuilt_twice, rebuilt);
    }
}

fn fuzz_media_outcomes_tags_and_json_parity(cursor: &mut BoundedCursor<'_>) {
    let source_epoch = if cursor.take_bool() {
        Some(cursor.take_u64())
    } else {
        None
    };
    let allow_loopback = cursor.take_bool();

    let tag_count = cursor.take_collection_len(12);
    let mut tags = Vec::with_capacity(tag_count);
    let mut imeta_only = Vec::new();
    for _ in 0..tag_count {
        if cursor.take_u8().is_multiple_of(4) {
            tags.push(vec!["p".to_owned(), cursor.take_string(32)]);
        } else {
            let tag = build_fuzzed_tag(cursor);
            if tag.first().map(String::as_str) == Some("imeta") {
                imeta_only.push(tag.clone());
            }
            tags.push(tag);
        }
    }

    let tag_outcomes = media_attachment_outcomes_from_tags(&tags, source_epoch, allow_loopback);
    let media_json = serde_json::json!({ "imeta": imeta_only });
    let json_outcomes =
        media_attachment_outcomes_from_media_json(Some(&media_json), source_epoch, allow_loopback);

    assert_eq!(tag_outcomes.len(), imeta_only.len());
    assert_eq!(tag_outcomes.len(), json_outcomes.len());
    for (idx, (left, right)) in tag_outcomes.iter().zip(json_outcomes.iter()).enumerate() {
        assert_eq!(left, right);
        match left {
            MediaAttachmentOutcome::Accepted {
                attachment_index,
                reference,
            } => {
                assert_eq!(*attachment_index as usize, idx);
                assert_eq!(reference.source_epoch, source_epoch.unwrap_or_default());
            }
            MediaAttachmentOutcome::Rejected {
                attachment_index, ..
            } => {
                assert_eq!(*attachment_index as usize, idx);
            }
        }
    }

    // Also probe arbitrary bounded JSON values into `media_attachment_outcomes_from_media_json`.
    let arbitrary_json = cursor.take_json_value(0);
    let _ = media_attachment_outcomes_from_media_json(
        Some(&arbitrary_json),
        source_epoch,
        allow_loopback,
    );
}

/// Check structural raw-JSON bounds (`<= MAX_INPUT_BYTES`, nesting depth
/// `<= MAX_NESTING_DEPTH`, collection elements `<= MAX_COLLECTION_ELEMENTS`)
/// before invoking `marmot_app::decode_received_event`. Returns `false` if the
/// structural bound check rejected `payload`.
pub fn fuzz_raw_event_json_bytes(payload: &[u8], source_epoch: u64, allow_loopback: bool) -> bool {
    if validate_default_json_bounds(payload).is_err() {
        return false;
    }
    let sender_hex = hex::encode([0x11_u8; 32]);
    let group_id = GroupId::new(vec![0x33_u8; 16]);
    let _ = decode_received_event(
        payload,
        &sender_hex,
        None,
        &group_id,
        source_epoch,
        None,
        &hex::encode([0x44_u8; 32]),
        1_700_000_005,
        Some(1_700_000_000),
        allow_loopback,
    );
    true
}

fn fuzz_decode_received_event(cursor: &mut BoundedCursor<'_>) {
    let sender_hex = hex::encode([0x11_u8; 32]);
    let other_hex = hex::encode([0x22_u8; 32]);
    let group_id = GroupId::new(vec![0x33_u8; 16]);
    let source_epoch = cursor.take_u64();
    let allow_loopback = cursor.take_bool();

    if cursor.take_bool() {
        // Raw JSON bytes directly to decode_received_event after structural bounds check.
        let _ = fuzz_raw_event_json_bytes(cursor.rest(), source_epoch, allow_loopback);
        return;
    }

    let kind = match cursor.take_u8() % 4 {
        0 => MARMOT_APP_EVENT_KIND_CHAT,
        1 => 1111, // NIP-22 comment
        2 => 7,
        _ => u64::from(cursor.take_u16()),
    };
    let tag_count = cursor.take_collection_len(8);
    let mut tags = Vec::with_capacity(tag_count);
    let mut has_e_root_for_comment = false;
    for _ in 0..tag_count {
        let tag = build_fuzzed_tag(cursor);
        if tag.first().map(String::as_str) == Some("E") {
            has_e_root_for_comment = true;
        }
        tags.push(tag);
    }
    if kind == 1111 && !has_e_root_for_comment && cursor.take_bool() && tags.len() < 8 {
        tags.push(vec!["E".to_owned(), hex::encode([0x55_u8; 32])]);
        tags.push(vec!["K".to_owned(), "9".to_owned()]);
    }

    let content = cursor.take_string(256);
    let created_at = 1_700_000_000_u64.saturating_add(u64::from(cursor.take_u16()));
    let pubkey = if cursor.take_u8().is_multiple_of(5) {
        other_hex.clone()
    } else {
        sender_hex.clone()
    };

    let mut event = MarmotAppEvent::new(pubkey.clone(), created_at, kind, tags.clone(), content);
    let tamper_id = cursor.take_u8().is_multiple_of(6);
    if tamper_id {
        event.id = canonical_event_id(&other_hex, created_at, kind, &tags, &event.content);
    }

    if let Ok(encoded) = event.encode() {
        let decoded = decode_received_event(
            &encoded,
            &sender_hex,
            Some("alice".to_owned()),
            &group_id,
            source_epoch,
            None,
            &hex::encode([0x44_u8; 32]),
            1_700_000_005,
            Some(1_700_000_000),
            allow_loopback,
        );
        if tamper_id || pubkey != sender_hex {
            assert!(
                decoded.is_none(),
                "tampered id or mismatched sender must fail closed"
            );
        }
    }
}
