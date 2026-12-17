use super::*;
// Crate-internal helpers/bounds these tests hand-build bytes against; they live
// in the per-concern submodules and are not part of the public surface.
use super::codec::encode_var_bytes;
use super::encrypted_media::{
    ENCRYPTED_MEDIA_BLOB_ENDPOINTS_VECTOR_MAX_LEN, ENCRYPTED_MEDIA_LOCATOR_KINDS_VECTOR_MAX_LEN,
};

#[test]
fn component_list_round_trips_sorted_ids() {
    let ids = BTreeSet::from([
        GROUP_ADMIN_POLICY_COMPONENT_ID,
        GROUP_PROFILE_COMPONENT_ID,
        NOSTR_ROUTING_COMPONENT_ID,
    ]);

    let encoded = encode_components_list(&ids);

    assert_eq!(decode_components_list(&encoded).unwrap(), ids);
}

#[test]
fn component_list_rejects_duplicate_or_trailing_bytes() {
    let duplicate_profile = vec![4, 0x80, 0x01, 0x80, 0x01];
    assert_eq!(
        decode_components_list(&duplicate_profile),
        Err("component list contains duplicate ids".into())
    );

    let mut trailing = encode_components_list(&BTreeSet::from([GROUP_PROFILE_COMPONENT_ID]));
    trailing.push(0);
    assert_eq!(
        decode_components_list(&trailing),
        Err("component list has trailing bytes".into())
    );
}

#[test]
fn component_list_rejects_non_canonical_id_order() {
    let descending = vec![4, 0x80, 0x02, 0x80, 0x01];
    assert_eq!(
        decode_components_list(&descending),
        Err("component list is not sorted".into())
    );
}

#[test]
fn quic_varint_decoder_rejects_non_canonical_lengths() {
    assert_eq!(
        decode_quic_varint(&[0x40, 0x3f]),
        Err("non-canonical QUIC varint length".into())
    );
}

#[test]
fn nostr_routing_round_trips_canonical_state() {
    let routing = NostrRoutingV1::new(
        [0x42; 32],
        vec![
            "wss://relay-b.example".into(),
            "wss://relay-a.example".into(),
        ],
    )
    .unwrap();

    let encoded = encode_nostr_routing_v1(&routing).unwrap();
    let decoded = decode_nostr_routing_v1(&encoded).unwrap();

    assert_eq!(
        decoded.relays,
        vec!["wss://relay-a.example", "wss://relay-b.example"]
    );
    assert_eq!(decoded.nostr_group_id, [0x42; 32]);
}

#[test]
fn nostr_routing_keeps_plaintext_relays_structurally_representable() {
    let routing = NostrRoutingV1::new([0x42; 32], vec!["ws://relay.example".into()]).unwrap();
    assert_eq!(
        decode_nostr_routing_v1(&encode_nostr_routing_v1(&routing).unwrap()).unwrap(),
        routing
    );
}

#[test]
fn nostr_routing_enforces_relay_count_boundaries() {
    assert!(NostrRoutingV1::new([0x42; 32], Vec::new()).is_err());
    let mut zero_encoded = vec![0x42; 32];
    encode_var_bytes(&[], &mut zero_encoded);
    assert_eq!(
        decode_nostr_routing_v1(&zero_encoded),
        Err("Nostr routing component must contain at least one relay".into())
    );

    let sixteen = (0..16)
        .map(|index| format!("wss://relay-{index:02}.example"))
        .collect();
    let sixteen = NostrRoutingV1::new([0x42; 32], sixteen).unwrap();
    assert_eq!(
        decode_nostr_routing_v1(&encode_nostr_routing_v1(&sixteen).unwrap()).unwrap(),
        sixteen
    );

    let seventeen = (0..17)
        .map(|index| format!("wss://relay-{index:02}.example"))
        .collect();
    assert_eq!(
        NostrRoutingV1::new([0x42; 32], seventeen),
        Err("Nostr routing component must contain at most 16 relays".into())
    );
    assert_eq!(
        NostrRoutingV1::new(
            [0x42; 32],
            vec!["wss://relay.example".to_owned(); NOSTR_ROUTING_MAX_RELAYS + 1],
        ),
        Err("Nostr routing component must contain at most 16 relays".into()),
        "known oversize input must be rejected before sorting or deduplication"
    );

    let mut seventeen_encoded = vec![0x42; 32];
    let mut relay_vector = Vec::new();
    for index in 0..17 {
        encode_var_bytes(
            format!("wss://relay-{index:02}.example").as_bytes(),
            &mut relay_vector,
        );
    }
    encode_var_bytes(&relay_vector, &mut seventeen_encoded);
    assert_eq!(
        decode_nostr_routing_v1(&seventeen_encoded),
        Err("Nostr routing component must contain at most 16 relays".into())
    );
}

#[test]
fn nostr_routing_rejects_oversized_relay_vector_before_reading_body() {
    let mut bytes = vec![0x42; 32];
    encode_quic_varint(8_225, &mut bytes).unwrap();
    assert_eq!(
        decode_nostr_routing_v1(&bytes),
        Err("Nostr relay vector exceeds maximum length".into())
    );
}

#[test]
fn group_profile_golden_distinguishes_absent_from_present_empty() {
    let absent: Option<GroupProfileV1> = None;
    let present_empty = GroupProfileV1 {
        name: String::new(),
        description: String::new(),
    };
    let encoded = encode_group_profile_v1(&present_empty).unwrap();

    assert!(absent.is_none());
    assert_eq!(encoded, vec![0x00, 0x00]);
    assert_eq!(decode_group_profile_v1(&encoded).unwrap(), present_empty);
}

#[test]
fn group_profile_codec_preserves_utf8_bytes_without_unicode_normalization() {
    let composed = GroupProfileV1 {
        name: "é".to_owned(),
        description: String::new(),
    };
    let decomposed = GroupProfileV1 {
        name: "e\u{301}".to_owned(),
        description: String::new(),
    };
    let composed_bytes = encode_group_profile_v1(&composed).unwrap();
    let decomposed_bytes = encode_group_profile_v1(&decomposed).unwrap();

    assert_ne!(composed_bytes, decomposed_bytes);
    assert_eq!(decode_group_profile_v1(&composed_bytes).unwrap(), composed);
    assert_eq!(
        decode_group_profile_v1(&decomposed_bytes).unwrap(),
        decomposed
    );
}

#[test]
fn group_profile_codec_rejects_oversized_length_before_reading_body() {
    let mut bytes = Vec::new();
    encode_quic_varint(257, &mut bytes).unwrap();
    assert_eq!(
        decode_group_profile_v1(&bytes),
        Err("group profile name exceeds maximum length".into())
    );
}

#[test]
fn blossom_image_codec_canonicalizes_on_encode_and_rejects_non_canonical_decode() {
    let image = GroupBlossomImageV1 {
        image_hash: vec![1; 32],
        image_key: vec![2; 32],
        image_nonce: vec![3; 12],
        image_upload_key: vec![4; 32],
        media_type: " Image/JPG; charset=utf-8 ".to_owned(),
    };
    let encoded = encode_group_blossom_image_v1(&image).unwrap();
    let decoded = decode_group_blossom_image_v1(&encoded).unwrap();
    assert_eq!(decoded.media_type, "image/jpeg");

    let non_canonical =
        encode_component_vectors(&[&[1; 32], &[2; 32], &[3; 12], &[4; 32], b"image/jpg"]);
    assert_eq!(
        decode_group_blossom_image_v1(&non_canonical),
        Err("group image media type is not canonical".into())
    );
}

#[test]
fn marmot_media_type_algorithm_matches_frozen_boundaries() {
    for (input, expected) in [
        ("image/png", "image/png"),
        ("\t Image/JPG \r; charset=utf-8", "image/jpeg"),
        ("application/vnd.marmot+json", "application/vnd.marmot+json"),
        ("x!#$%&'*+-.^_`|~/y", "x!#$%&'*+-.^_`|~/y"),
    ] {
        assert_eq!(
            canonicalize_marmot_media_type(input),
            Ok(expected.to_owned())
        );
    }

    let type_too_long = format!("{}/x", "a".repeat(65));
    for invalid in [
        "image",
        "image/png/extra",
        "/png",
        "image/",
        "image/(png)",
        "image/π",
        "\u{000b}image/png",
        type_too_long.as_str(),
    ] {
        assert!(
            canonicalize_marmot_media_type(invalid).is_err(),
            "invalid media type {invalid:?} must be rejected"
        );
    }
}

#[test]
fn blossom_image_codec_rejects_oversized_length_before_reading_body() {
    let mut bytes = Vec::new();
    encode_quic_varint(33, &mut bytes).unwrap();
    assert_eq!(
        decode_group_blossom_image_v1(&bytes),
        Err("group image hash exceeds maximum length".into())
    );
}

#[test]
fn blossom_image_debug_redacts_cryptographic_fields() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<GroupBlossomImageV1>();

    let image = GroupBlossomImageV1 {
        image_hash: vec![222; 32],
        image_key: vec![223; 32],
        image_nonce: vec![224; 12],
        image_upload_key: vec![225; 32],
        media_type: "image/png".to_owned(),
    };

    let debug = format!("{image:?}");
    for byte in [222, 223, 224, 225] {
        assert!(
            !debug.contains(&byte.to_string()),
            "cryptographic byte {byte} leaked through Debug: {debug}"
        );
    }
    assert!(debug.contains("image/png"));
}

#[test]
fn encrypted_media_policy_round_trips_ordered_endpoints() {
    let policy = EncryptedMediaPolicyV1::blossom_default(
        vec![
            "https://blossom-a.example/upload-root/".to_owned(),
            "https://blossom-b.example".to_owned(),
        ],
        false,
    )
    .unwrap();

    let encoded = encode_encrypted_media_policy_v1(&policy).unwrap();
    let decoded = decode_encrypted_media_policy_v1(&encoded).unwrap();

    assert_eq!(decoded.media_format, ENCRYPTED_MEDIA_FORMAT_V1);
    assert_eq!(decoded.allowed_locator_kinds, vec![BLOSSOM_LOCATOR_KIND_V1]);
    // WHATWG serialization preserves a non-empty path's trailing slash and
    // serializes an empty path as `/`, so both stored URLs end in `/`.
    assert_eq!(
        decoded.default_blob_endpoints,
        vec![
            BlobStoreEndpointV1 {
                locator_kind: BLOSSOM_LOCATOR_KIND_V1.to_owned(),
                base_url: "https://blossom-a.example/upload-root/".to_owned(),
            },
            BlobStoreEndpointV1 {
                locator_kind: BLOSSOM_LOCATOR_KIND_V1.to_owned(),
                base_url: "https://blossom-b.example/".to_owned(),
            },
        ]
    );
}

#[test]
fn encrypted_media_v2_policy_has_independent_golden_bytes() {
    const EXPECTED: &[u8] = &[
        0x12, 0x65, 0x6e, 0x63, 0x72, 0x79, 0x70, 0x74, 0x65, 0x64, 0x2d, 0x6d, 0x65, 0x64, 0x69,
        0x61, 0x2d, 0x76, 0x32, // "encrypted-media-v2"
        0x0b, 0x0a, 0x62, 0x6c, 0x6f, 0x73, 0x73, 0x6f, 0x6d, 0x2d, 0x76,
        0x31, // ["blossom-v1"]
        0x27, 0x0a, 0x62, 0x6c, 0x6f, 0x73, 0x73, 0x6f, 0x6d, 0x2d, 0x76, 0x31, 0x1b, 0x68, 0x74,
        0x74, 0x70, 0x73, 0x3a, 0x2f, 0x2f, 0x62, 0x6c, 0x6f, 0x73, 0x73, 0x6f, 0x6d, 0x2e, 0x70,
        0x72, 0x69, 0x6d, 0x61, 0x6c, 0x2e, 0x6e, 0x65, 0x74,
        0x2f, // [{"blossom-v1", "https://blossom.primal.net/"}]
    ];
    let policy =
        EncryptedMediaPolicyV2::blossom_default(["https://blossom.primal.net".to_owned()]).unwrap();

    assert_eq!(encode_encrypted_media_policy_v2(&policy).unwrap(), EXPECTED);
    assert_eq!(decode_encrypted_media_policy_v2(EXPECTED).unwrap(), policy);
    assert!(decode_encrypted_media_policy_v1(EXPECTED).is_err());
    assert!(
        decode_encrypted_media_policy_v2(
            &encode_encrypted_media_policy_v1(
                &EncryptedMediaPolicyV1::blossom_default(
                    ["https://blossom.primal.net".to_owned()],
                    false,
                )
                .unwrap(),
            )
            .unwrap(),
        )
        .is_err()
    );
}

#[test]
fn encrypted_media_v2_endpoint_validity_is_not_destination_policy() {
    for raw in [
        "http://10.0.0.1/media",
        "https://127.0.0.1/",
        "http://localhost:3000/",
    ] {
        assert_eq!(
            validate_and_normalize_blob_endpoint_url_v2(raw),
            Ok(raw.to_owned())
        );
    }
    for raw in [
        "ftp://media.example/",
        "https://user@media.example/",
        "https://media.example/?token=x",
        "https://media.example/#fragment",
    ] {
        assert!(
            validate_and_normalize_blob_endpoint_url_v2(raw).is_err(),
            "{raw} must be rejected"
        );
    }
}

#[test]
fn encrypted_media_v2_decode_rejects_noncanonical_and_duplicate_state() {
    let mut allowed = Vec::new();
    encode_var_bytes(BLOSSOM_LOCATOR_KIND_V1.as_bytes(), &mut allowed);
    encode_var_bytes(BLOSSOM_LOCATOR_KIND_V1.as_bytes(), &mut allowed);
    let mut endpoints = Vec::new();
    encode_var_bytes(BLOSSOM_LOCATOR_KIND_V1.as_bytes(), &mut endpoints);
    encode_var_bytes(b"https://blossom.primal.net/", &mut endpoints);
    let duplicate = encode_component_vectors(&[
        ENCRYPTED_MEDIA_FORMAT_V2.as_bytes(),
        allowed.as_slice(),
        endpoints.as_slice(),
    ]);
    assert_eq!(
        decode_encrypted_media_policy_v2(&duplicate),
        Err("encrypted media policy has a duplicate allowed locator kind".into())
    );

    let mut allowed = Vec::new();
    encode_var_bytes(BLOSSOM_LOCATOR_KIND_V1.as_bytes(), &mut allowed);
    let mut endpoints = Vec::new();
    encode_var_bytes(BLOSSOM_LOCATOR_KIND_V1.as_bytes(), &mut endpoints);
    encode_var_bytes(b"https://blossom.primal.net", &mut endpoints);
    let noncanonical = encode_component_vectors(&[
        ENCRYPTED_MEDIA_FORMAT_V2.as_bytes(),
        allowed.as_slice(),
        endpoints.as_slice(),
    ]);
    assert_eq!(
        decode_encrypted_media_policy_v2(&noncanonical),
        Err("encrypted media endpoint base URL is not normalized".into())
    );
}

#[test]
fn encrypted_media_policy_decode_rejects_oversized_top_level_vectors() {
    let mut oversized_allowed = Vec::new();
    encode_var_bytes(ENCRYPTED_MEDIA_FORMAT_V1.as_bytes(), &mut oversized_allowed);
    encode_quic_varint(
        (ENCRYPTED_MEDIA_LOCATOR_KINDS_VECTOR_MAX_LEN + 1) as u64,
        &mut oversized_allowed,
    )
    .unwrap();
    assert_eq!(
        decode_encrypted_media_policy_v1(&oversized_allowed),
        Err("encrypted media locator kinds exceeds maximum length".into())
    );

    let mut oversized_endpoints = Vec::new();
    encode_var_bytes(
        ENCRYPTED_MEDIA_FORMAT_V1.as_bytes(),
        &mut oversized_endpoints,
    );
    encode_var_bytes(&[], &mut oversized_endpoints);
    encode_quic_varint(
        (ENCRYPTED_MEDIA_BLOB_ENDPOINTS_VECTOR_MAX_LEN + 1) as u64,
        &mut oversized_endpoints,
    )
    .unwrap();
    assert_eq!(
        decode_encrypted_media_policy_v1(&oversized_endpoints),
        Err("encrypted media default blob endpoints exceeds maximum length".into())
    );
}

#[test]
fn encrypted_media_policy_rejects_non_https_except_loopback_dev_http() {
    assert!(
        EncryptedMediaPolicyV1::blossom_default(vec!["http://media.example".to_owned()], false,)
            .is_err()
    );
    assert!(
        EncryptedMediaPolicyV1::blossom_default(vec!["http://127.0.0.1:3000".to_owned()], false,)
            .is_err()
    );
    let local =
        EncryptedMediaPolicyV1::blossom_default(vec!["http://127.0.0.1:3000/".to_owned()], true)
            .unwrap();
    // WHATWG keeps the path's `/`; the dev loopback http URL is stored as-is.
    assert_eq!(
        local.default_blob_endpoints[0].base_url,
        "http://127.0.0.1:3000/"
    );
    assert_eq!(
        validate_and_normalize_blob_endpoint_url("https://10.0.0.1", false),
        Err("encrypted media endpoint URL must not point at a non-routable address".into())
    );
    assert_eq!(
        validate_and_normalize_blob_endpoint_url("https://[2001:2::1]", false),
        Err("encrypted media endpoint URL must not point at a non-routable address".into())
    );
    for raw in ["https://localhost./", "https://sub.localhost./"] {
        assert_eq!(
            validate_and_normalize_blob_endpoint_url(raw, false),
            Err("encrypted media https endpoint must not point at localhost".into())
        );
    }
}

/// Regression for #374: the spec's invalidity list (group-encrypted-media-v1.md)
/// names only userinfo / fragments / missing-host / unsafe-host. A query string
/// is NOT invalid, and WHATWG parse-and-serialize preserves it, so a query-bearing
/// endpoint is valid normalized state and must be accepted on the decode/commit
/// path. The sibling avatar validator behaves the same way.
#[test]
fn encrypted_media_endpoint_accepts_query_string() {
    assert_eq!(
        validate_and_normalize_blob_endpoint_url("https://blossom.example/?x=1", false),
        Ok("https://blossom.example/?x=1".to_owned())
    );
    // The regression that forked commit acceptance was on the decode path, so
    // exercise it explicitly: a query-bearing endpoint must survive the full
    // encode -> decode_encrypted_media_policy_v1 round-trip (which dispatches
    // through validate_blob_endpoint_url_is_canonical, the commit-acceptance
    // check #374 names), not just producer-side construction.
    let policy = EncryptedMediaPolicyV1::blossom_default(
        vec!["https://blossom.example/?x=1".to_owned()],
        false,
    )
    .expect("query-bearing endpoint is valid policy state");
    let encoded = encode_encrypted_media_policy_v1(&policy).expect("query-bearing policy encodes");
    let decoded = decode_encrypted_media_policy_v1(&encoded)
        .expect("query-bearing endpoint is accepted on the decode/commit-acceptance path");
    assert_eq!(
        decoded.default_blob_endpoints,
        vec![BlobStoreEndpointV1 {
            locator_kind: BLOSSOM_LOCATOR_KIND_V1.to_owned(),
            base_url: "https://blossom.example/?x=1".to_owned(),
        }]
    );
}

/// Fixed encode→bytes vector pinning the corrected #171 layout: each
/// `BlobStoreEndpointV1` is the concatenation `{locator_kind, base_url}` with
/// NO per-item length wrapper, matching `allowed_locator_kinds` and the spec's
/// `Type items<V>` (one outer length, then concatenated items).
///
/// Policy:
///   media_format           = "encrypted-media-v1"
///   allowed_locator_kinds  = ["blossom-v1"]
///   default_blob_endpoints = [{ "blossom-v1", "https://blossom.primal.net/" }]
#[test]
fn encrypted_media_policy_encodes_endpoints_without_per_item_wrapper() {
    const EXPECTED: &[u8] = &[
        0x12, 0x65, 0x6e, 0x63, 0x72, 0x79, 0x70, 0x74, 0x65, 0x64, 0x2d, 0x6d, 0x65, 0x64, 0x69,
        0x61, 0x2d, 0x76, 0x31, // <media_format len=0x12>"encrypted-media-v1"
        0x0b, // allowed_locator_kinds outer length = 11
        0x0a, 0x62, 0x6c, 0x6f, 0x73, 0x73, 0x6f, 0x6d, 0x2d, 0x76,
        0x31, // <kind len=0x0a>"blossom-v1"
        0x27, // default_blob_endpoints outer length = 39 (= 11 kind + 28 url, no wrapper)
        0x0a, 0x62, 0x6c, 0x6f, 0x73, 0x73, 0x6f, 0x6d, 0x2d, 0x76,
        0x31, // <kind len=0x0a>"blossom-v1"
        0x1b, 0x68, 0x74, 0x74, 0x70, 0x73, 0x3a, 0x2f, 0x2f, 0x62, 0x6c, 0x6f, 0x73, 0x73, 0x6f,
        0x6d, 0x2e, 0x70, 0x72, 0x69, 0x6d, 0x61, 0x6c, 0x2e, 0x6e, 0x65, 0x74,
        0x2f, // <url len=0x1b>"https://blossom.primal.net/"
    ];

    let policy = EncryptedMediaPolicyV1::blossom_default(
        vec!["https://blossom.primal.net".to_owned()],
        false,
    )
    .unwrap();
    let encoded = encode_encrypted_media_policy_v1(&policy).unwrap();
    assert_eq!(encoded, EXPECTED);
    // The fixed bytes round-trip back to the same policy.
    assert_eq!(decode_encrypted_media_policy_v1(EXPECTED).unwrap(), policy);
}

/// Decode is strict: a body carrying the OLD per-item-wrapped endpoint layout
/// (an extra QUIC length prefix around each `{locator_kind, base_url}`) is not
/// canonical and MUST be rejected, not silently re-parsed.
#[test]
fn encrypted_media_policy_decode_rejects_extra_per_item_endpoint_prefix() {
    // Same policy as the fixed vector above, but with the legacy wrapper byte
    // (0x28 outer endpoints length, 0x27 per-item wrapper) before the item.
    const OLD_WRAPPED: &[u8] = &[
        0x12, 0x65, 0x6e, 0x63, 0x72, 0x79, 0x70, 0x74, 0x65, 0x64, 0x2d, 0x6d, 0x65, 0x64, 0x69,
        0x61, 0x2d, 0x76, 0x31, 0x0b, 0x0a, 0x62, 0x6c, 0x6f, 0x73, 0x73, 0x6f, 0x6d, 0x2d, 0x76,
        0x31, 0x28, // endpoints outer length = 40 (1 wrapper byte + 39 item)
        0x27, // legacy per-item wrapper length = 39
        0x0a, 0x62, 0x6c, 0x6f, 0x73, 0x73, 0x6f, 0x6d, 0x2d, 0x76, 0x31, 0x1b, 0x68, 0x74, 0x74,
        0x70, 0x73, 0x3a, 0x2f, 0x2f, 0x62, 0x6c, 0x6f, 0x73, 0x73, 0x6f, 0x6d, 0x2e, 0x70, 0x72,
        0x69, 0x6d, 0x61, 0x6c, 0x2e, 0x6e, 0x65, 0x74, 0x2f,
    ];
    assert!(decode_encrypted_media_policy_v1(OLD_WRAPPED).is_err());
}

/// Decode rejects a duplicate entry in `allowed_locator_kinds` rather than
/// deduplicating it (canonical-encoding.md "Canonical decoding").
#[test]
fn encrypted_media_policy_decode_rejects_duplicate_allowed_locator_kind() {
    let mut allowed = Vec::new();
    encode_var_bytes(BLOSSOM_LOCATOR_KIND_V1.as_bytes(), &mut allowed);
    encode_var_bytes(BLOSSOM_LOCATOR_KIND_V1.as_bytes(), &mut allowed);
    let mut endpoints = Vec::new();
    encode_var_bytes(BLOSSOM_LOCATOR_KIND_V1.as_bytes(), &mut endpoints);
    encode_var_bytes(b"https://blossom.primal.net/", &mut endpoints);
    let bytes = encode_component_vectors(&[
        ENCRYPTED_MEDIA_FORMAT_V1.as_bytes(),
        allowed.as_slice(),
        endpoints.as_slice(),
    ]);
    assert_eq!(
        decode_encrypted_media_policy_v1(&bytes),
        Err("encrypted media policy has a duplicate allowed locator kind".into())
    );
}

/// Decode rejects a duplicate `default_blob_endpoints` entry rather than
/// deduplicating it.
#[test]
fn encrypted_media_policy_decode_rejects_duplicate_endpoint() {
    let mut allowed = Vec::new();
    encode_var_bytes(BLOSSOM_LOCATOR_KIND_V1.as_bytes(), &mut allowed);
    let mut endpoints = Vec::new();
    for _ in 0..2 {
        encode_var_bytes(BLOSSOM_LOCATOR_KIND_V1.as_bytes(), &mut endpoints);
        encode_var_bytes(b"https://blossom.primal.net/", &mut endpoints);
    }
    let bytes = encode_component_vectors(&[
        ENCRYPTED_MEDIA_FORMAT_V1.as_bytes(),
        allowed.as_slice(),
        endpoints.as_slice(),
    ]);
    assert_eq!(
        decode_encrypted_media_policy_v1(&bytes),
        Err("encrypted media policy has a duplicate default blob endpoint".into())
    );
}

/// Decode rejects a non-normalized endpoint base URL (missing the WHATWG
/// empty-path `/`) rather than repairing it.
#[test]
fn encrypted_media_policy_decode_rejects_non_normalized_endpoint_url() {
    let mut allowed = Vec::new();
    encode_var_bytes(BLOSSOM_LOCATOR_KIND_V1.as_bytes(), &mut allowed);
    let mut endpoints = Vec::new();
    encode_var_bytes(BLOSSOM_LOCATOR_KIND_V1.as_bytes(), &mut endpoints);
    // WHATWG-normalized form is "https://blossom.primal.net/"; the trailing
    // slash is missing here, so the stored bytes are not canonical.
    encode_var_bytes(b"https://blossom.primal.net", &mut endpoints);
    let bytes = encode_component_vectors(&[
        ENCRYPTED_MEDIA_FORMAT_V1.as_bytes(),
        allowed.as_slice(),
        endpoints.as_slice(),
    ]);
    assert_eq!(
        decode_encrypted_media_policy_v1(&bytes),
        Err("encrypted media endpoint base URL is not normalized".into())
    );
}

/// Decode rejects uppercase locator kinds in each field without lowercasing.
#[test]
fn encrypted_media_policy_decode_rejects_non_canonical_locator_kind() {
    for (allowed_kinds, endpoint_kind, expected_error) in [
        (
            // The malformed entry is unused, so endpoint checks cannot reject it.
            &[BLOSSOM_LOCATOR_KIND_V1, "Blossom-V1"][..],
            BLOSSOM_LOCATOR_KIND_V1,
            "allowed locator kind must contain only lowercase ASCII letters, digits, and '-'",
        ),
        (
            &[BLOSSOM_LOCATOR_KIND_V1][..],
            "Blossom-V1",
            "endpoint locator kind must contain only lowercase ASCII letters, digits, and '-'",
        ),
    ] {
        let mut allowed = Vec::new();
        for kind in allowed_kinds {
            encode_var_bytes(kind.as_bytes(), &mut allowed);
        }
        let mut endpoints = Vec::new();
        encode_var_bytes(endpoint_kind.as_bytes(), &mut endpoints);
        encode_var_bytes(b"https://blossom.primal.net/", &mut endpoints);
        let bytes = encode_component_vectors(&[
            ENCRYPTED_MEDIA_FORMAT_V1.as_bytes(),
            allowed.as_slice(),
            endpoints.as_slice(),
        ]);
        assert_eq!(
            decode_encrypted_media_policy_v1(&bytes),
            Err(expected_error.into())
        );
    }
}

/// Decode rejects a non-canonical `media_format` (e.g. with surrounding
/// whitespace) rather than trimming it.
#[test]
fn encrypted_media_policy_decode_rejects_non_canonical_media_format() {
    let mut allowed = Vec::new();
    encode_var_bytes(BLOSSOM_LOCATOR_KIND_V1.as_bytes(), &mut allowed);
    let mut endpoints = Vec::new();
    encode_var_bytes(BLOSSOM_LOCATOR_KIND_V1.as_bytes(), &mut endpoints);
    encode_var_bytes(b"https://blossom.primal.net/", &mut endpoints);
    let bytes = encode_component_vectors(&[
        b" encrypted-media-v1 ",
        allowed.as_slice(),
        endpoints.as_slice(),
    ]);
    assert_eq!(
        decode_encrypted_media_policy_v1(&bytes),
        Err(format!(
            "encrypted media format must be {ENCRYPTED_MEDIA_FORMAT_V1}"
        ))
    );
}

#[test]
fn group_avatar_contact_policy_rejects_reserved_and_documentation_ipv6_ranges() {
    for raw in [
        "https://[2001:db8::1]/a.png",
        "https://[2001:db8:abcd:12::1]/a.png",
        "https://[3ffe::1]/a.png",
        "https://[3fff::1]/a.png",
        "https://[3fff:0fff::1]/a.png",
        "https://[3fff:1000::1]/a.png",
    ] {
        assert!(
            validate_and_normalize_group_avatar_url(raw).is_ok(),
            "{raw} must remain valid group state"
        );
        assert_eq!(
            reject_unsafe_group_avatar_contact_url(raw),
            Err("group avatar URL must not point at a non-routable address".into()),
            "{raw} should be rejected by contact policy"
        );
    }
    assert!(reject_unsafe_group_avatar_contact_url("https://[2606:4700::1]/a.png").is_ok());
}

#[test]
fn group_avatar_contact_policy_rejects_iana_special_purpose_ipv6_pool() {
    for raw in [
        "https://[2001:1::1]/a.png",
        "https://[2001:2::1]/a.png",
        "https://[2001:4:112::1]/a.png",
        "https://[2001:20::1]/a.png",
        "https://[2001:1ff:ffff::1]/a.png",
    ] {
        assert!(
            validate_and_normalize_group_avatar_url(raw).is_ok(),
            "{raw} must remain valid group state"
        );
        assert!(
            reject_unsafe_group_avatar_contact_url(raw).is_err(),
            "{raw} should be rejected by contact policy"
        );
    }
    assert!(reject_unsafe_group_avatar_contact_url("https://[2001:200::1]/a.png").is_ok());
}

#[test]
fn nostr_routing_rejects_non_canonical_relay_list() {
    let routing = NostrRoutingV1 {
        nostr_group_id: [0x42; 32],
        relays: vec![
            "wss://relay-b.example".into(),
            "wss://relay-a.example".into(),
        ],
    };

    assert_eq!(
        encode_nostr_routing_v1(&routing),
        Err("Nostr relay URLs must be sorted and unique".into())
    );
}

#[test]
fn nostr_routing_rejects_invalid_relay_urls() {
    for relay in [
        "https://relay.example",
        "wss://user@relay.example",
        "wss://relay.example#fragment",
        "wss://",
    ] {
        let routing = NostrRoutingV1 {
            nostr_group_id: [0x42; 32],
            relays: vec![relay.to_owned()],
        };
        assert!(
            encode_nostr_routing_v1(&routing).is_err(),
            "{relay} should be rejected"
        );
    }
}

#[test]
fn group_avatar_url_validity_does_not_apply_contact_safety_policy() {
    for raw in [
        "https://localhost/avatar.png",
        "https://127.0.0.1/avatar.png",
        "https://10.0.0.1/avatar.png",
        "https://[::1]/avatar.png",
        "https://[2001:db8::1]/avatar.png",
    ] {
        assert!(
            validate_and_normalize_group_avatar_url(raw).is_ok(),
            "component validity must not reject locally unsafe destination {raw}"
        );
        assert!(
            reject_unsafe_group_avatar_contact_url(raw).is_err(),
            "contact policy must still reject locally unsafe destination {raw}"
        );
    }
}

#[test]
fn group_avatar_url_round_trips_all_fields() {
    let avatar = GroupAvatarUrlV1 {
        url: "https://cdn.example.com/avatar.png".to_owned(),
        dim: b"512x512".to_vec(),
        thumbhash: b"abc123".to_vec(),
    };
    let bytes = encode_group_avatar_url_v1(&avatar).unwrap();
    assert_eq!(decode_group_avatar_url_v1(&bytes).unwrap(), avatar);
}

#[test]
fn group_avatar_url_round_trips_url_only() {
    let avatar = GroupAvatarUrlV1 {
        url: "https://cdn.example.com/avatar.png".to_owned(),
        dim: Vec::new(),
        thumbhash: Vec::new(),
    };
    let bytes = encode_group_avatar_url_v1(&avatar).unwrap();
    assert_eq!(decode_group_avatar_url_v1(&bytes).unwrap(), avatar);
}

#[test]
fn group_avatar_url_empty_state_round_trips_as_absent() {
    let absent = GroupAvatarUrlV1::default();
    let bytes = encode_group_avatar_url_v1(&absent).unwrap();
    assert_eq!(decode_group_avatar_url_v1(&bytes).unwrap(), absent);
}

#[test]
fn group_avatar_url_absent_state_rejects_hints() {
    let absent_with_hint = GroupAvatarUrlV1 {
        url: String::new(),
        dim: b"512x512".to_vec(),
        thumbhash: Vec::new(),
    };

    assert!(encode_group_avatar_url_v1(&absent_with_hint).is_err());
}

#[test]
fn group_avatar_url_requires_https() {
    for raw in [
        "http://cdn.example.com/a.png",
        "ftp://cdn.example.com/a.png",
        "ws://cdn.example.com/a.png",
    ] {
        assert!(
            validate_and_normalize_group_avatar_url(raw).is_err(),
            "{raw} should be rejected"
        );
    }
}

#[test]
fn group_avatar_url_rejects_credentials_and_fragment() {
    assert!(
        validate_and_normalize_group_avatar_url("https://user:pass@cdn.example.com/a").is_err()
    );
    assert!(validate_and_normalize_group_avatar_url("https://cdn.example.com/a#frag").is_err());
}

#[test]
fn group_avatar_url_enforces_max_length() {
    let long = format!(
        "https://cdn.example.com/{}",
        "a".repeat(GROUP_AVATAR_URL_MAX_LEN)
    );
    assert!(validate_and_normalize_group_avatar_url(&long).is_err());
}

#[test]
fn group_avatar_url_normalizes_on_ingest() {
    let normalized =
        validate_and_normalize_group_avatar_url("https://CDN.Example.COM:443/a.png").unwrap();
    // Host lowercased and default https port dropped.
    assert_eq!(normalized, "https://cdn.example.com/a.png");
}

#[test]
fn group_avatar_url_decode_rejects_non_normalized_url() {
    // Hand-build bytes carrying a non-normalized (uppercase host) URL.
    let mut bytes = Vec::new();
    let raw = "https://CDN.EXAMPLE.COM/a.png";
    encode_var_bytes(raw.as_bytes(), &mut bytes);
    encode_var_bytes(b"", &mut bytes);
    encode_var_bytes(b"", &mut bytes);
    assert!(decode_group_avatar_url_v1(&bytes).is_err());
}

#[test]
fn group_avatar_url_decode_rejects_absent_state_with_hints() {
    let mut bytes = Vec::new();
    encode_var_bytes(b"", &mut bytes);
    encode_var_bytes(b"512x512", &mut bytes);
    encode_var_bytes(b"", &mut bytes);

    assert!(decode_group_avatar_url_v1(&bytes).is_err());
}

#[test]
fn group_avatar_url_decode_rejects_trailing_bytes() {
    let avatar = GroupAvatarUrlV1 {
        url: "https://cdn.example.com/a.png".to_owned(),
        dim: Vec::new(),
        thumbhash: Vec::new(),
    };
    let mut bytes = encode_group_avatar_url_v1(&avatar).unwrap();
    bytes.push(0);
    assert!(decode_group_avatar_url_v1(&bytes).is_err());
}

#[test]
fn group_avatar_url_codec_preserves_opaque_hint_bytes() {
    // dim/thumbhash are opaque length-bounded hints. Decoding must preserve
    // their bytes even when an application renderer cannot interpret them as
    // UTF-8, otherwise encode(decode(bytes)) collapses distinct valid states.
    let url = validate_and_normalize_group_avatar_url("https://cdn.example.com/a.png").unwrap();
    let mut bytes = Vec::new();
    encode_var_bytes(url.as_bytes(), &mut bytes);
    encode_var_bytes(&[0xff, 0xfe], &mut bytes); // non-UTF-8 dim
    encode_var_bytes(&[0x80, 0x81, 0x82], &mut bytes); // non-UTF-8 thumbhash

    let decoded = decode_group_avatar_url_v1(&bytes)
        .expect("non-UTF-8 opaque hints must not invalidate the avatar component");
    assert_eq!(decoded.url, url);
    assert_eq!(
        encode_group_avatar_url_v1(&decoded).unwrap(),
        bytes,
        "canonical decode/re-encode must preserve opaque hint bytes"
    );
}

#[test]
fn group_avatar_hint_length_is_bounded() {
    let avatar = GroupAvatarUrlV1 {
        url: "https://cdn.example.com/a.png".to_owned(),
        dim: vec![b'a'; GROUP_AVATAR_HINT_MAX_LEN + 1],
        thumbhash: Vec::new(),
    };
    assert!(encode_group_avatar_url_v1(&avatar).is_err());
}

#[test]
fn protocol_component_ids_stay_below_the_application_range() {
    // The app-facing write gate admits ids purely by this boundary, so the
    // boundary is only sound while the registry stays underneath it. A new
    // protocol component at or above 0xf000 would silently become writable
    // by applications and collide with whatever already claimed that id.
    for id in super::PROTOCOL_OWNED_APP_COMPONENT_IDS {
        assert!(
            *id < super::APP_OWNED_APP_COMPONENT_ID_START,
            "protocol component {id:#06x} reaches into the application range"
        );
    }
}

#[test]
fn withdrawn_multi_device_join_id_is_not_protocol_owned() {
    // The registry withdrew 0x800a (marmot#427). Leaving it off the list makes
    // the engine treat its data like any unassigned id's; the application-range
    // boundary still keeps applications off it, as off every protocol id.
    assert!(!super::PROTOCOL_OWNED_APP_COMPONENT_IDS.contains(&0x800a));
}

#[test]
fn group_avatar_contact_policy_rejects_non_https_schemes() {
    for raw in [
        "http://cdn.example.com/a.png",
        "ftp://cdn.example.com/a.png",
        "ws://cdn.example.com/a.png",
        "wss://cdn.example.com/a.png",
        "file:///etc/passwd",
        "data:image/png;base64,AAAA",
    ] {
        assert_eq!(
            reject_unsafe_group_avatar_contact_url(raw),
            Err("group avatar URL scheme must be https".into()),
            "{raw} must be rejected by contact policy"
        );
    }
    assert!(reject_unsafe_group_avatar_contact_url("https://cdn.example.com/a.png").is_ok());
}

#[test]
fn quic_varint_encode_rejects_out_of_range_values_without_mutating_output() {
    for value in [
        0,
        63,
        64,
        16_383,
        16_384,
        1_073_741_823,
        1_073_741_824,
        MAX_QUIC_VARINT,
    ] {
        let mut encoded = Vec::new();
        encode_quic_varint(value, &mut encoded).unwrap();
        assert_eq!(
            decode_quic_varint(&encoded).unwrap(),
            (value, encoded.len())
        );
    }

    let sentinel = vec![0xaa, 0xbb];
    for overflow in [1u64 << 62, u64::MAX] {
        let mut out = sentinel.clone();
        let err = encode_quic_varint(overflow, &mut out).unwrap_err();
        assert!(
            err.contains("exceeds maximum"),
            "unexpected error for {overflow}: {err}"
        );
        assert_eq!(out, sentinel, "error must leave output buffer unmodified");
    }
}

#[test]
fn nostr_welcome_wrap_key_v1_canonical_spec_vector_and_roundtrip() {
    use sha2::{Digest, Sha256};

    let key = NostrWelcomeWrapKeyV1::new(
        NOSTR_WELCOME_WRAP_KEY_KEM_MLKEM768_X25519,
        vec![0x01; NOSTR_WELCOME_WRAP_KEY_MLKEM768_X25519_PK_LEN],
    )
    .expect("spec test vector public_key is valid");
    let encoded = encode_nostr_welcome_wrap_key_v1(&key).unwrap();
    assert_eq!(encoded.len(), NOSTR_WELCOME_WRAP_KEY_CANONICAL_LEN);
    assert_eq!(
        &encoded[..8],
        &[0x64, 0x7a, 0x44, 0xc0, 0x01, 0x01, 0x01, 0x01]
    );
    let digest = hex::encode(Sha256::digest(&encoded));
    assert_eq!(
        digest,
        "9c4dfd3fcc36f80cfba9a6dc555e8fcc6b342c33957ddbebd0c08f1623751292"
    );
    let decoded = decode_nostr_welcome_wrap_key_v1(&encoded).unwrap();
    assert_eq!(decoded, key);
}

#[test]
fn nostr_welcome_wrap_key_v1_rejects_fips203_out_of_range_and_low_order_points() {
    // 1. Unsupported kem_id and wrong lengths.
    assert!(NostrWelcomeWrapKeyV1::new(0x0020, vec![0x01; 1216]).is_err());
    assert!(NostrWelcomeWrapKeyV1::new(0x647a, vec![0x01; 1215]).is_err());
    assert!(NostrWelcomeWrapKeyV1::new(0x647a, vec![0x01; 1217]).is_err());

    // 2. FIPS 203 §7.2 modulus check: q = 3329 = 0x0d01 must fail in both even (c0) and odd (c1) slots.
    // Max valid coefficient 3328 = 0x0d00 succeeds in both slots.
    let mut max_valid = vec![0x01; 1216];
    max_valid[0] = 0x00;
    max_valid[1] = 0x0d; // c0 = 3328, c1 = 0x00 | (0x01 << 4) = 16
    assert!(NostrWelcomeWrapKeyV1::new(0x647a, max_valid).is_ok());

    let mut even_3329 = vec![0x01; 1216];
    even_3329[0] = 0x01;
    even_3329[1] = 0x0d; // c0 = 3329
    assert!(NostrWelcomeWrapKeyV1::new(0x647a, even_3329).is_err());

    let mut odd_3329 = vec![0x01; 1216];
    // c1 = (b1 >> 4) | (b2 << 4) = 0x0d01 -> b1[7:4] = 1, b2 = 0xd0
    odd_3329[1152 - 3 + 1] = 0x10;
    odd_3329[1152 - 3 + 2] = 0xd0;
    assert!(NostrWelcomeWrapKeyV1::new(0x647a, odd_3329).is_err());

    let mut even_4095_mid = vec![0x01; 1216];
    even_4095_mid[300] = 0xff;
    even_4095_mid[301] = 0x0f;
    assert!(NostrWelcomeWrapKeyV1::new(0x647a, even_4095_mid).is_err());

    // Seed bytes [1152..1184] (rho) are unrestricted even when >= 3329 if packed as 12-bit ints.
    let mut unrestricted_rho = vec![0x01; 1216];
    unrestricted_rho[1152..1184].fill(0xff);
    assert!(NostrWelcomeWrapKeyV1::new(0x647a, unrestricted_rho).is_ok());

    // 3. Curve25519 low-order points (RFC 7748 §6.1 / RFC 9180 §7.1.1).
    let bad_x25519_points: [[u8; 32]; 7] = [
        [0x00; 32], // 0
        {
            let mut p = [0x00; 32];
            p[0] = 0x01; // 1
            p
        },
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ], // order-8 point
        [
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
            0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
            0xd0, 0x9f, 0x11, 0x57,
        ], // order-8 point
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ], // p - 1 (order 2)
        [
            0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ], // p = 2^255 - 19 (equiv 0)
        [
            0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff,
        ], // p + 1 + high bit set (equiv 1)
    ];
    for bad in bad_x25519_points {
        let mut pk = vec![0x01; 1216];
        pk[1184..1216].copy_from_slice(&bad);
        assert!(
            NostrWelcomeWrapKeyV1::new(0x647a, pk).is_err(),
            "low-order X25519 point {bad:02x?} must be rejected"
        );
    }

    // 4. Decode rejects trailing bytes and non-canonical QUIC varint lengths.
    let valid = encode_nostr_welcome_wrap_key_v1(
        &NostrWelcomeWrapKeyV1::new(0x647a, vec![0x01; 1216]).unwrap(),
    )
    .unwrap();
    let mut trailing = valid.clone();
    trailing.push(0x00);
    assert!(decode_nostr_welcome_wrap_key_v1(&trailing).is_err());

    let mut non_canonical = vec![0x64, 0x7a, 0x80, 0x00, 0x04, 0xc0];
    non_canonical.extend(std::iter::repeat_n(0x01, 1216));
    assert!(decode_nostr_welcome_wrap_key_v1(&non_canonical).is_err());
}

#[test]
fn encrypted_media_v1_ipv6_validity_is_independent_of_dial_policy() {
    for (literal, valid) in [
        ("3ffe::1", true),
        ("2001:1000::1", true),
        ("2001:db8::1", false),
        ("2001:1ff::1", false),
        ("2002::1", false),
        ("3fff:fff::1", false),
        ("::ffff:7f00:1", false),
        ("fc00::1", false),
    ] {
        let url = format!("https://[{literal}]/");
        let mut allowed = Vec::new();
        encode_var_bytes(BLOSSOM_LOCATOR_KIND_V1.as_bytes(), &mut allowed);
        let mut endpoints = allowed.clone();
        encode_var_bytes(url.as_bytes(), &mut endpoints);
        let bytes =
            encode_component_vectors(&[ENCRYPTED_MEDIA_FORMAT_V1.as_bytes(), &allowed, &endpoints]);
        assert_eq!(
            decode_encrypted_media_policy_v1(&bytes).is_ok(),
            valid,
            "{literal}"
        );
        assert!(
            reject_non_public_ip(literal.parse().unwrap(), false).is_err(),
            "{literal}"
        );
    }
}
