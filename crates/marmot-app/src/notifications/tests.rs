use super::push_v2::*;
use super::*;
use secp256k1::{Keypair, Secp256k1, ecdh::SharedSecret};

fn server_secret() -> SecretKey {
    let secp = Secp256k1::new();
    for candidate in 1_u8..=u8::MAX {
        let secret = SecretKey::from_slice(&[candidate; 32]).unwrap();
        let public = SecpPublicKey::from_secret_key(&secp, &secret);
        let (_, parity) = public.x_only_public_key();
        if parity == Parity::Even {
            return secret;
        }
    }
    unreachable!("test secret with even x-only parity should exist")
}

fn server_pubkey_hex(secret: &SecretKey) -> String {
    let secp = Secp256k1::new();
    let public = SecpPublicKey::from_secret_key(&secp, secret);
    let (xonly, _) = public.x_only_public_key();
    hex::encode(xonly.serialize())
}

#[test]
fn trigger_relays_merge_record_hints_before_10050_inbox_relays() {
    // Contract: hints are prioritized first and merged with the server's
    // kind-10050 inbox relays (deduplicated with stable order) so a single
    // token relay_hint is never a single point of failure (#4668).
    let selected = select_notification_trigger_relays(
        &["wss://hint.example".to_owned()],
        &[
            "wss://hint.example".to_owned(),
            "wss://inbox.example".to_owned(),
        ],
    );
    assert_eq!(
        selected,
        vec![
            "wss://hint.example".to_owned(),
            "wss://inbox.example".to_owned(),
        ]
    );

    // Distinct non-root paths on the same host remain distinct, while bare-root
    // trailing-slash variants deduplicate as the same relay identity.
    assert_eq!(
        select_notification_trigger_relays(
            &["wss://relay.example/inbox".to_owned()],
            &["wss://relay.example/inbox/".to_owned()],
        ),
        vec![
            "wss://relay.example/inbox".to_owned(),
            "wss://relay.example/inbox/".to_owned(),
        ]
    );
    assert_eq!(
        select_notification_trigger_relays(
            &["wss://relay.example/".to_owned()],
            &["wss://relay.example".to_owned()],
        ),
        vec!["wss://relay.example/".to_owned()]
    );
}

#[test]
fn trigger_relays_cap_preserves_10050_relays_when_hints_overflow() {
    // Regression: many distinct peer-supplied relay_hints must stay within the
    // 16-endpoint route cap without crowding out the server's kind-10050 relays,
    // including when an inbox relay also appears as a hint beyond the cutoff.
    let hints = (0..20)
        .map(|i| format!("wss://hint-{i}.example"))
        .collect::<Vec<_>>();
    let inboxes = vec![
        "wss://inbox-a.example".to_owned(),
        "wss://inbox-b.example".to_owned(),
    ];
    let selected = select_notification_trigger_relays(&hints, &inboxes);
    assert_eq!(selected.len(), MAX_NOTIFICATION_TRIGGER_RELAYS);
    assert_eq!(selected[0], "wss://hint-0.example");
    assert!(selected.contains(&"wss://inbox-a.example".to_owned()));
    assert!(selected.contains(&"wss://inbox-b.example".to_owned()));

    // Overlapping overflow: 16 distinct peer hints followed by a 17th hint
    // equal to the server's sole kind-10050 relay must still preserve that
    // server inbox relay rather than dropping it after deduplication.
    let mut overlapping_hints = (0..MAX_NOTIFICATION_TRIGGER_RELAYS)
        .map(|i| format!("wss://hint-{i}.example"))
        .collect::<Vec<_>>();
    overlapping_hints.push("wss://inbox-only.example".to_owned());
    let overlapping_selected = select_notification_trigger_relays(
        &overlapping_hints,
        &["wss://inbox-only.example".to_owned()],
    );
    assert_eq!(overlapping_selected.len(), MAX_NOTIFICATION_TRIGGER_RELAYS);
    assert!(
        overlapping_selected.contains(&"wss://inbox-only.example".to_owned()),
        "server 10050 relay must survive even when duplicated past the hint cutoff"
    );

    // Partial overlap across the cutoff with >= half-budget server inboxes:
    // all 8 guaranteed server inboxes must still appear in the final 16.
    let eight_inboxes = (0..8)
        .map(|i| format!("wss://inbox-{i}.example"))
        .collect::<Vec<_>>();
    let mut mixed_overflow = (0..12)
        .map(|i| format!("wss://hint-{i}.example"))
        .collect::<Vec<_>>();
    mixed_overflow.extend(eight_inboxes.iter().cloned());
    let mixed_selected = select_notification_trigger_relays(&mixed_overflow, &eight_inboxes);
    assert_eq!(mixed_selected.len(), MAX_NOTIFICATION_TRIGGER_RELAYS);
    for inbox in &eight_inboxes {
        assert!(
            mixed_selected.contains(inbox),
            "guaranteed server 10050 relay {inbox} must survive hint overflow"
        );
    }

    // Verify MAX_NOTIFICATION_TRIGGER_RELAYS matches transport-nostr's
    // RelaySafetyPolicy default route cap so merged lists never trip it.
    let policy = transport_nostr::RelaySafetyPolicy::default();
    let endpoints = selected
        .iter()
        .cloned()
        .map(cgka_traits::TransportEndpoint)
        .collect::<Vec<_>>();
    assert!(
        policy
            .sanitize_endpoints(endpoints.clone(), "trigger cap match")
            .is_ok(),
        "merged list at MAX_NOTIFICATION_TRIGGER_RELAYS must pass RelaySafetyPolicy"
    );
    let mut over_cap = endpoints;
    over_cap.push(cgka_traits::TransportEndpoint(
        "wss://one-too-many.example".to_owned(),
    ));
    assert!(
        policy
            .sanitize_endpoints(over_cap, "trigger cap overflow")
            .is_err(),
        "RelaySafetyPolicy cap changed; update MAX_NOTIFICATION_TRIGGER_RELAYS to match"
    );
}

#[test]
fn trigger_relays_fall_back_to_10050_when_no_hint() {
    // Hint absent -> the server account's published kind-10050 inbox relays.
    let selected = select_notification_trigger_relays(
        &[],
        &[
            "wss://inbox-a.example".to_owned(),
            "wss://inbox-b.example".to_owned(),
        ],
    );
    assert_eq!(
        selected,
        vec![
            "wss://inbox-a.example".to_owned(),
            "wss://inbox-b.example".to_owned(),
        ]
    );
}

#[test]
fn trigger_relays_empty_when_neither_hint_nor_10050() {
    // Neither -> unreachable (caller skips as the genuine last resort).
    assert!(select_notification_trigger_relays(&[], &[]).is_empty());
    // Blank entries are not relays.
    assert!(select_notification_trigger_relays(&["   ".to_owned()], &["".to_owned()]).is_empty());
}

#[test]
fn trigger_relays_dedup_with_stable_order() {
    let selected = select_notification_trigger_relays(
        &[
            "wss://a.example".to_owned(),
            "wss://a.example".to_owned(),
            "wss://b.example".to_owned(),
        ],
        &[],
    );
    assert_eq!(
        selected,
        vec!["wss://a.example".to_owned(), "wss://b.example".to_owned()]
    );
}

#[test]
fn token_records_by_server_keeps_hintless_records_for_10050_fallback() {
    // A token record with no relay hint must still be grouped so the trigger
    // publisher can fall back to the server's kind-10050 inbox relays. Only
    // the local account's own tokens are dropped here.
    let server = "aa".repeat(32);
    let group_id_hex = "ee".repeat(32);
    let tokens = vec![
        GroupPushTokenRecord {
            group_id_hex: group_id_hex.clone(),
            member_id_hex: "bb".repeat(32),
            leaf_index: 1,
            platform: PushPlatform::Apns,
            token_fingerprint: "fp1".to_owned(),
            server_pubkey_hex: server.clone(),
            relay_hint: None,
            encrypted_token: vec![1, 2, 3],
            owner_ts: 0,
            owner_sig: String::new(),
            updated_at_ms: 0,
        },
        GroupPushTokenRecord {
            group_id_hex,
            member_id_hex: "cc".repeat(32),
            leaf_index: 2,
            platform: PushPlatform::Fcm,
            token_fingerprint: "fp2".to_owned(),
            server_pubkey_hex: server.clone(),
            relay_hint: Some("wss://hint.example".to_owned()),
            encrypted_token: vec![4, 5, 6],
            owner_ts: 0,
            owner_sig: String::new(),
            updated_at_ms: 0,
        },
    ];
    let grouped = token_records_by_server(tokens, "dd".repeat(32).as_str());
    let records = grouped.get(&server).expect("server group present");
    assert_eq!(records.len(), 2);
}

fn device_token_record(
    member_id_hex: &str,
    leaf_index: u32,
    device_token: &[u8],
    owner_ts: i64,
) -> GroupPushTokenRecord {
    let group_id = [0xee_u8; 32];
    GroupPushTokenRecord {
        group_id_hex: hex::encode(group_id),
        member_id_hex: member_id_hex.to_owned(),
        leaf_index,
        platform: PushPlatform::Apns,
        token_fingerprint: push_token_fingerprint(
            &group_id,
            member_id_hex,
            PushPlatform::Apns,
            device_token,
        )
        .unwrap(),
        server_pubkey_hex: "aa".repeat(32),
        relay_hint: Some("wss://hint.example".to_owned()),
        encrypted_token: vec![leaf_index as u8; PUSH_ENCRYPTED_TOKEN_LEN],
        owner_ts,
        owner_sig: String::new(),
        updated_at_ms: owner_ts,
    }
}

fn selected_leaves(grouped: &BTreeMap<String, Vec<GroupPushTokenRecord>>) -> Vec<(String, u32)> {
    grouped
        .values()
        .flatten()
        .map(|record| (record.member_id_hex.clone(), record.leaf_index))
        .collect()
}

#[test]
fn token_records_by_server_keeps_every_sibling_leaf() {
    let bob = "bb".repeat(32);
    let tokens = vec![
        device_token_record(&bob, 1, b"phone", 1),
        device_token_record(&bob, 4, b"tablet", 1),
    ];
    let grouped = token_records_by_server(tokens, "dd".repeat(32).as_str());
    assert_eq!(selected_leaves(&grouped), vec![(bob.clone(), 1), (bob, 4)]);
}

#[test]
fn token_records_by_server_sends_one_push_per_device_token() {
    let bob = "bb".repeat(32);
    let carol = "cc".repeat(32);
    let tokens = vec![
        device_token_record(&bob, 1, b"phone", 10),
        device_token_record(&bob, 2, b"tablet", 5),
        device_token_record(&bob, 3, b"tablet", 5),
        device_token_record(&bob, 4, b"phone", 20),
        // Another account naming the same token is not collapsed into Bob's.
        device_token_record(&carol, 5, b"phone", 1),
    ];
    let grouped = token_records_by_server(tokens, "dd".repeat(32).as_str());
    // The newest owner_ts wins; equal stamps keep the lowest leaf.
    assert_eq!(
        selected_leaves(&grouped),
        vec![(bob.clone(), 2), (bob, 4), (carol, 5)]
    );
}

#[test]
fn token_records_by_server_excludes_local_sibling_leaves() {
    let local = "dd".repeat(32);
    let bob = "bb".repeat(32);
    let tokens = vec![
        device_token_record(&bob, 1, b"bob-phone", 1),
        device_token_record(&local, 0, b"local-phone", 1),
        device_token_record(&local, 3, b"local-tablet", 1),
    ];
    let grouped = token_records_by_server(tokens, &local);
    assert_eq!(selected_leaves(&grouped), vec![(bob, 1)]);
}

fn debug_info_for(
    tokens: Vec<GroupPushTokenRecord>,
    local: &str,
    member_leaves: &[(&String, u32)],
    local_leaf_index: Option<u32>,
) -> GroupPushDebugInfo {
    let member_leaves = member_leaves
        .iter()
        .map(|(member, leaf_index)| ((*member).clone(), *leaf_index))
        .collect::<Vec<_>>();
    group_debug_info(
        NotificationSettings {
            account_ref: "local".to_owned(),
            account_id_hex: local.to_owned(),
            local_notifications_enabled: true,
            native_push_enabled: true,
        },
        None,
        tokens,
        local,
        &member_leaves,
        local_leaf_index,
    )
}

/// `(member, leaf, active_leaf, member_matches_active_leaf)` per entry.
fn debug_leaf_states(info: &GroupPushDebugInfo) -> Vec<(String, u32, bool, bool)> {
    let mut states = info
        .tokens
        .iter()
        .map(|entry| {
            (
                entry.member_id_hex.clone(),
                entry.leaf_index,
                entry.active_leaf,
                entry.member_matches_active_leaf,
            )
        })
        .collect::<Vec<_>>();
    states.sort();
    states
}

#[test]
fn group_debug_info_matches_records_past_a_blank_leaf() {
    let alice = "aa".repeat(32);
    let bob = "bb".repeat(32);
    let carol = "cc".repeat(32);
    // Bob's removal blanked leaf 1, so Carol is second in member order but
    // still holds leaf 2.
    let info = debug_info_for(
        vec![
            device_token_record(&alice, 0, b"alice", 1),
            device_token_record(&bob, 1, b"bob", 1),
            device_token_record(&carol, 2, b"carol", 1),
        ],
        &carol,
        &[(&alice, 0), (&carol, 2)],
        Some(2),
    );
    assert_eq!(
        debug_leaf_states(&info),
        vec![
            (alice, 0, true, true),
            (bob, 1, false, false),
            (carol, 2, true, true),
        ]
    );
    assert_eq!(
        (
            info.total_token_count,
            info.active_token_count,
            info.stale_token_count
        ),
        (3, 2, 1)
    );
    assert_eq!(info.local_registration.local_leaf_index, Some(2));
}

#[test]
fn group_debug_info_counts_each_sibling_leaf_and_old_leaves_as_stale() {
    let local = "dd".repeat(32);
    let bob = "bb".repeat(32);
    // Bob's devices hold leaves 1 and 3; his record on leaf 2 is from a device
    // that left. Leaf 2 now holds the local device's sibling.
    let info = debug_info_for(
        vec![
            device_token_record(&bob, 1, b"bob-phone", 1),
            device_token_record(&bob, 2, b"bob-old-phone", 1),
            device_token_record(&bob, 3, b"bob-tablet", 1),
            device_token_record(&bob, 5, b"bob-older-phone", 1),
            device_token_record(&local, 4, b"local-tablet", 1),
        ],
        &local,
        &[(&local, 0), (&bob, 1), (&local, 2), (&bob, 3), (&local, 4)],
        Some(4),
    );
    assert_eq!(
        debug_leaf_states(&info),
        vec![
            (bob.clone(), 1, true, true),
            (bob.clone(), 2, true, false),
            (bob.clone(), 3, true, true),
            (bob, 5, true, false),
            (local, 4, true, true),
        ]
    );
    assert_eq!(
        (
            info.total_token_count,
            info.active_token_count,
            info.stale_token_count
        ),
        (5, 3, 2)
    );
    // The local account holds three leaves; the device's own is reported.
    assert_eq!(info.local_registration.local_leaf_index, Some(4));
}

#[test]
fn apns_token_encryption_uses_platform_byte_0x01() {
    let secret = server_secret();
    let blob = encrypted_push_token(
        PushPlatform::Apns,
        &[0xAA, 0xBB, 0xCC],
        &server_pubkey_hex(&secret),
    )
    .unwrap();
    assert_eq!(blob.len(), PUSH_ENCRYPTED_TOKEN_LEN);
    let (platform, token) = decrypt_push_token_for_test(&blob, &secret).unwrap();
    assert_eq!(platform.platform_byte(), 0x01);
    assert_eq!(token, vec![0xAA, 0xBB, 0xCC]);
}

#[test]
fn fcm_token_encryption_uses_platform_byte_0x02() {
    let secret = server_secret();
    let blob = encrypted_push_token(
        PushPlatform::Fcm,
        b"opaque-fcm-token",
        &server_pubkey_hex(&secret),
    )
    .unwrap();
    assert_eq!(blob.len(), PUSH_ENCRYPTED_TOKEN_LEN);
    let (platform, token) = decrypt_push_token_for_test(&blob, &secret).unwrap();
    assert_eq!(platform.platform_byte(), 0x02);
    assert_eq!(token, b"opaque-fcm-token");
}

#[test]
fn push_key_derivation_uses_raw_shared_point_x_coordinate() {
    let secp = Secp256k1::new();
    let server_secret = SecretKey::from_slice(&[0x11; 32]).unwrap();
    let server_public = SecpPublicKey::from_secret_key(&secp, &server_secret);
    let peer_secret = SecretKey::from_slice(&[0x22; 32]).unwrap();
    let peer_public = SecpPublicKey::from_secret_key(&secp, &peer_secret);

    let shared_x = secp256k1_ecdh_x(&peer_public, &server_secret);
    assert_eq!(
        hex::encode(shared_x),
        "77e0510d5042e2f5e9e59c977b81eeed590cf7d20c1c51da451a8eaa9fdc45ff"
    );
    assert_eq!(secp256k1_ecdh_x(&server_public, &peer_secret), shared_x);

    let raw_x_key = push_encryption_key(&shared_x).unwrap();
    assert_eq!(
        hex::encode(raw_x_key),
        "34110cc8dea4cfa89652aea4868499fc2761a0f672ba5b0f4d81c920f800048e"
    );

    let hashed_shared = SharedSecret::new(&peer_public, &server_secret).secret_bytes();
    let hashed_helper_key = push_encryption_key(&hashed_shared).unwrap();

    assert_ne!(raw_x_key, hashed_helper_key);
}

#[test]
fn apns_hex_and_fcm_opaque_tokens_are_accepted() {
    assert_eq!(
        parse_provider_token(PushPlatform::Apns, "00aaff").unwrap(),
        vec![0x00, 0xAA, 0xFF]
    );
    assert_eq!(
        parse_provider_token(PushPlatform::Fcm, "abc.DEF:_-").unwrap(),
        b"abc.DEF:_-"
    );
}

#[test]
fn empty_malformed_or_too_long_tokens_are_rejected_without_secret_material() {
    for (platform, token) in [
        (PushPlatform::Apns, ""),
        (PushPlatform::Apns, "AABB"),
        (PushPlatform::Apns, "not-hex"),
        (PushPlatform::Fcm, ""),
    ] {
        let err = parse_provider_token(platform, token).expect_err("token should fail");
        if !token.is_empty() {
            assert!(!err.to_string().contains(token));
        }
    }
    let too_long = "x".repeat(PUSH_MAX_PROVIDER_TOKEN_LEN + 1);
    let err = parse_provider_token(PushPlatform::Fcm, &too_long).unwrap_err();
    assert!(!err.to_string().contains(&too_long));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_token_gossip_normalizes_relay_hint_before_signing_and_storage() {
    let owner = Keys::generate();
    let token_bytes = b"provider-token".to_vec();
    let registration = StoredPushRegistration {
        registration: PushRegistration {
            account_ref: "alice".to_owned(),
            account_id_hex: owner.public_key().to_hex(),
            platform: PushPlatform::Fcm,
            token_fingerprint: local_push_token_fingerprint(
                &owner.public_key().to_hex(),
                PushPlatform::Fcm,
                &token_bytes,
            )
            .unwrap(),
            server_pubkey_hex: Keys::generate().public_key().to_hex(),
            relay_hint: Some(" \twss://relay.example\n".to_owned()),
            created_at_ms: 1,
            updated_at_ms: 1,
            last_shared_at_ms: None,
        },
        token_bytes,
    };

    let group_id = [0xef_u8; 16];
    let (payload, record) = local_token_gossip_payload(
        hex::encode(group_id),
        owner.public_key().to_hex(),
        1,
        &registration,
        unix_now_ms(),
        &owner,
    )
    .await
    .unwrap();

    assert_eq!(
        record.token_fingerprint,
        push_token_fingerprint(
            &group_id,
            &owner.public_key().to_hex(),
            PushPlatform::Fcm,
            &registration.token_bytes,
        )
        .unwrap()
    );
    assert_ne!(
        record.token_fingerprint,
        registration.registration.token_fingerprint
    );

    assert_eq!(record.relay_hint.as_deref(), Some("wss://relay.example"));
    assert_eq!(
        payload.tokens[0].relay_hint.as_deref(),
        Some("wss://relay.example")
    );
    assert_eq!(
        record
            .owner_proof()
            .event(PUSH_OWNER_PROOF_EVENT_KIND)
            .unwrap()
            .kind,
        Kind::Custom(PUSH_OWNER_PROOF_EVENT_KIND)
    );
    assert!(record.verify_owner_sig(ProtocolProfile::Current));
}

#[test]
fn kind_446_content_is_bounded_to_32_encrypted_tokens() {
    let tokens = (0..33_u8).map(|i| vec![i; 1084]).collect::<Vec<_>>();
    let content = build_notification_rumor_content(&tokens[..32]).unwrap();
    assert_eq!(
        BASE64_STANDARD.decode(content).unwrap(),
        tokens[..32].concat()
    );
    assert!(matches!(
        build_notification_rumor_content(&tokens),
        Err(AppError::InvalidPushToken(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_chunks_round_trip_at_wire_size_boundary() {
    let server = Keys::generate();
    let tokens = (0..20)
        .map(|index| vec![index as u8; PUSH_ENCRYPTED_TOKEN_LEN])
        .collect::<Vec<_>>();
    let oversized = build_notification_gift_wrap(&server.public_key().to_hex(), &tokens)
        .await
        .unwrap()
        .to_verified_nostr_event()
        .unwrap();
    assert!(serde_json::to_vec(&oversized).unwrap().len() > 65_536);

    let mut received = Vec::new();
    let mut chunk_sizes = Vec::new();
    for chunk in padded_notification_trigger_chunks(&tokens) {
        let wrap = build_notification_gift_wrap(&server.public_key().to_hex(), &chunk)
            .await
            .unwrap();
        let event = wrap.to_verified_nostr_event().unwrap();
        assert!(serde_json::to_vec(&event).unwrap().len() <= 65_536);
        let gift = nostr::nips::nip59::extract_rumor(&server, &event).unwrap();
        assert_eq!(
            gift.rumor.kind,
            Kind::Custom(KIND_MARMOT_NOTIFICATION_RUMOR as u16)
        );
        let content = BASE64_STANDARD.decode(gift.rumor.content).unwrap();
        assert_eq!(content.len() % PUSH_ENCRYPTED_TOKEN_LEN, 0);
        chunk_sizes.push(content.len() / PUSH_ENCRYPTED_TOKEN_LEN);
        let (real, padding) = content.split_at(content.len() - PUSH_ENCRYPTED_TOKEN_LEN);
        assert!(!tokens.iter().any(|token| token == padding));
        received.extend_from_slice(real);
    }
    // 18 real tokens plus one padding chunk fill the 19-chunk wire limit.
    assert_eq!(chunk_sizes, [19, 3]);
    assert_eq!(received, tokens.concat());
}

#[test]
fn trigger_padding_is_fresh_per_send_and_never_decrypts() {
    let secret = server_secret();
    let token = encrypted_push_token(
        PushPlatform::Fcm,
        b"opaque-fcm-token",
        &server_pubkey_hex(&secret),
    )
    .unwrap();
    let tokens = vec![token.clone()];
    let first = padded_notification_trigger_chunks(&tokens).collect::<Vec<_>>();
    let second = padded_notification_trigger_chunks(&tokens).collect::<Vec<_>>();
    for chunks in [&first, &second] {
        assert_eq!(chunks.len(), 1);
        let [real, padding] = chunks[0].as_slice() else {
            panic!("one real token and one padding chunk");
        };
        assert_eq!(real, &token);
        assert!(decrypt_push_token_for_test(real, &secret).is_ok());
        assert_eq!(padding.len(), PUSH_ENCRYPTED_TOKEN_LEN);
        assert!(decrypt_push_token_for_test(padding, &secret).is_err());
    }
    // Servers dedup triggers on the decoded content's SHA-256.
    let digest = |chunks: &[Vec<Vec<u8>>]| {
        let content = build_notification_rumor_content(&chunks[0]).unwrap();
        Sha256::digest(BASE64_STANDARD.decode(content).unwrap())
    };
    assert_ne!(digest(&first), digest(&second));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kind_446_rumor_only_carries_version_tag_and_no_routing_metadata() {
    use nostr::nips::nip59::UnwrappedGift;

    let secret = server_secret();
    let server_pubkey_hex = server_pubkey_hex(&secret);
    let token = vec![7_u8; PUSH_ENCRYPTED_TOKEN_LEN];

    let wrap = build_notification_gift_wrap(&server_pubkey_hex, &[token.clone(), token])
        .await
        .unwrap();
    let event = wrap.to_verified_nostr_event().unwrap();

    let server_keys = Keys::new(nostr::prelude::SecretKey::from(secret));
    let UnwrappedGift { rumor, .. } = UnwrappedGift::from_gift_wrap(&server_keys, &event).unwrap();

    assert_eq!(
        rumor.kind,
        Kind::Custom(KIND_MARMOT_NOTIFICATION_RUMOR as u16)
    );
    let tag_slices: Vec<&[String]> = rumor.tags.iter().map(|tag| tag.as_slice()).collect();
    assert_eq!(
        tag_slices,
        vec![[NOTIFICATION_VERSION_TAG.to_owned(), PUSH_VERSION.to_owned()].as_slice()],
        "rumor must carry only the version tag; any p/e/k/h/d/relays tag would leak routing metadata"
    );

    let decoded = BASE64_STANDARD.decode(&rumor.content).unwrap();
    assert_eq!(decoded.len(), PUSH_ENCRYPTED_TOKEN_LEN * 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kind_446_rumor_v1_and_v2_timestamps_are_fuzzed_within_nip59_window() {
    use nostr::nips::nip59::UnwrappedGift;

    let secret = server_secret();
    let server_pubkey_hex = server_pubkey_hex(&secret);
    let server_keys = Keys::new(nostr::prelude::SecretKey::from(secret));
    let v1_token = vec![7_u8; PUSH_ENCRYPTED_TOKEN_LEN];
    let v2_token = vec![9_u8; push_v2::PUSH_ENCRYPTED_TOKEN_V2_LEN];

    let before = Timestamp::now().as_secs();
    let mut v1_timestamps = Vec::with_capacity(8);
    let mut v2_direct_timestamps = Vec::with_capacity(8);
    let mut v2_wrapped_timestamps = Vec::with_capacity(8);

    for _ in 0..8 {
        let wrap_v1 =
            build_notification_gift_wrap(&server_pubkey_hex, std::slice::from_ref(&v1_token))
                .await
                .unwrap();
        let UnwrappedGift {
            rumor: v1_rumor, ..
        } = UnwrappedGift::from_gift_wrap(
            &server_keys,
            &wrap_v1.to_verified_nostr_event().unwrap(),
        )
        .unwrap();
        v1_timestamps.push(v1_rumor.created_at.as_secs());

        let v2_rumor_direct = push_v2::build_notification_rumor_v2(
            Keys::generate().public_key(),
            std::slice::from_ref(&v2_token),
        )
        .unwrap();
        v2_direct_timestamps.push(v2_rumor_direct.created_at.as_secs());

        let wrap_v2 = push_v2::build_notification_gift_wrap_v2(
            &server_pubkey_hex,
            std::slice::from_ref(&v2_token),
        )
        .await
        .unwrap();
        let UnwrappedGift {
            rumor: v2_rumor, ..
        } = UnwrappedGift::from_gift_wrap(
            &server_keys,
            &wrap_v2.to_verified_nostr_event().unwrap(),
        )
        .unwrap();
        v2_wrapped_timestamps.push(v2_rumor.created_at.as_secs());
    }
    let after = Timestamp::now().as_secs();
    let min_allowed = before.saturating_sub(172_800);

    for (label, timestamps) in [
        ("v1 gift wrap", &v1_timestamps),
        ("v2 direct rumor", &v2_direct_timestamps),
        ("v2 gift wrap", &v2_wrapped_timestamps),
    ] {
        for &ts in timestamps {
            assert!(
                (min_allowed..=after).contains(&ts),
                "{label} created_at {ts} outside NIP-59 fuzz window [{min_allowed}, {after}]"
            );
        }
        assert!(
            timestamps.iter().any(|&ts| ts < before.saturating_sub(60)),
            "{label} rumor timestamps were not fuzzed into the past: {timestamps:?}"
        );
        let distinct: HashSet<u64> = timestamps.iter().copied().collect();
        assert!(
            distinct.len() > 1,
            "{label} rumor timestamps must be randomized across triggers: {timestamps:?}"
        );
    }
}

#[test]
fn malformed_push_gossip_returns_error_without_leaking_payload_content() {
    let group_id_hex = "ab".repeat(32);
    let garbage = "not-json {{ <invalid> deadbeefcafe";

    for kind in [
        MARMOT_APP_EVENT_KIND_PUSH_TOKEN_UPDATE,
        MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST,
        MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL,
    ] {
        let err =
            parse_push_gossip(kind, &group_id_hex, garbage).expect_err("garbage gossip must error");
        assert!(matches!(err, AppError::InvalidPushGossip(_)));
        let rendered = err.to_string();
        assert!(
            !rendered.contains("deadbeefcafe") && !rendered.contains(garbage),
            "InvalidPushGossip display must not leak raw payload bytes (kind {kind})"
        );
    }
}

#[test]
fn push_gossip_with_wrong_version_is_rejected_as_advisory() {
    let group_id_hex = "ab".repeat(32);
    let stale_payload = r#"{"v":"stale-legacy","tokens":[]}"#;
    let err = parse_push_gossip(
        MARMOT_APP_EVENT_KIND_PUSH_TOKEN_UPDATE,
        &group_id_hex,
        stale_payload,
    )
    .expect_err("wrong version must error");
    assert!(matches!(err, AppError::InvalidPushGossip(_)));
}

#[test]
fn unsupported_push_gossip_kind_returns_error_not_panic() {
    let err = parse_push_gossip(99_999, "00".repeat(32).as_str(), "{}")
        .expect_err("unsupported kind must error cleanly");
    assert!(matches!(err, AppError::InvalidPushGossip(_)));
}

fn valid_push_entry_json() -> serde_json::Value {
    serde_json::json!({
        "member_id_hex": "ab".repeat(32),
        "leaf_index": 1,
        "platform": "apns",
        "token_fingerprint": "sha256:0123456789abcdef01234567",
        "server_pubkey_hex": "cd".repeat(32),
        "relay_hint": "wss://relay.example",
        "encrypted_token": BASE64_STANDARD.encode(vec![0_u8; PUSH_ENCRYPTED_TOKEN_LEN]),
        "owner_ts": 1,
        "owner_sig": "00".repeat(64),
    })
}

fn valid_push_removal_json() -> serde_json::Value {
    let mut entry = valid_push_entry_json();
    let object = entry.as_object_mut().expect("entry is an object");
    object.remove("relay_hint");
    object.remove("encrypted_token");
    entry
}

#[test]
fn push_gossip_array_boundaries_accept_0_1_31_and_32_entries() {
    let group_id_hex = "ef".repeat(32);
    for len in [0_u32, 1, 31, 32] {
        let entries = |make: fn() -> serde_json::Value| {
            (0..len)
                .map(|leaf| {
                    let mut entry = make();
                    entry["leaf_index"] = leaf.into();
                    entry
                })
                .collect::<Vec<_>>()
        };
        let add = serde_json::json!({"v": PUSH_VERSION, "tokens": entries(valid_push_entry_json)})
            .to_string();
        let remove =
            serde_json::json!({"v": PUSH_VERSION, "removals": entries(valid_push_removal_json)})
                .to_string();
        let PushGossipAction::Upsert(records) =
            parse_push_gossip(MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST, &group_id_hex, &add).unwrap()
        else {
            panic!("expected upserts")
        };
        let PushGossipAction::Remove(removals) = parse_push_gossip(
            MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL,
            &group_id_hex,
            &remove,
        )
        .unwrap() else {
            panic!("expected removals")
        };
        assert!(
            records.iter().map(|record| record.leaf_index).eq(0..len),
            "add length {len}"
        );
        assert!(
            removals.iter().map(|record| record.leaf_index).eq(0..len),
            "removal length {len}"
        );
    }
}

#[test]
fn maliciously_large_arrays_stop_at_the_bounded_preflight() {
    let entries = "{},".repeat(33);
    let add = format!(r#"{{"v":"{PUSH_VERSION}","tokens":[{entries}!]}}"#);
    let remove = format!(r#"{{"v":"{PUSH_VERSION}","removals":[{entries}!]}}"#);
    for err in [
        serde_json::from_str::<PushTokenGossipShape>(&add)
            .err()
            .unwrap(),
        serde_json::from_str::<PushTokenRemovalShape>(&remove)
            .err()
            .unwrap(),
    ] {
        assert!(err.to_string().contains("exceeds 32 entries"), "{err}");
    }
}

#[test]
fn oversized_arrays_do_zero_signature_verifications_and_yield_zero_records() {
    let owner = Keys::generate();
    let owner_id = owner.public_key().to_hex();
    let group_id_hex = "ef".repeat(32);
    let server = "cd".repeat(32);
    let record = signed_token_record(&owner, &group_id_hex, 1, &server, 100);
    let removal = signed_removal_record(&owner, &group_id_hex, 1, &server, 101);
    let add_entry = serde_json::to_value(PushTokenGossipEntry::from_record(&record)).unwrap();
    let removal_entry = serde_json::json!({
        "member_id_hex": removal.member_id_hex,
        "leaf_index": removal.leaf_index,
        "platform": removal.platform.as_str(),
        "token_fingerprint": removal.token_fingerprint,
        "server_pubkey_hex": removal.server_pubkey_hex,
        "owner_ts": removal.owner_ts,
        "owner_sig": removal.owner_sig,
    });

    let single = serde_json::json!({"v": PUSH_VERSION, "tokens": [add_entry.clone()]}).to_string();
    reset_owner_signature_verification_count();
    let verified = verify_push_gossip(
        parse_push_gossip(
            MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST,
            &group_id_hex,
            &single,
        )
        .unwrap(),
        &group_id_hex,
        std::slice::from_ref(&owner_id),
    );
    assert!(matches!(verified, PushGossipAction::Upsert(records) if records.len() == 1));
    assert_eq!(
        owner_signature_verification_count(),
        1,
        "positive control: the counter observes real owner-proof verification"
    );

    for (kind, content) in [
        (
            MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST,
            serde_json::json!({
                "v": PUSH_VERSION,
                "tokens": vec![add_entry; 33],
            })
            .to_string(),
        ),
        (
            MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL,
            serde_json::json!({
                "v": PUSH_VERSION,
                "removals": vec![removal_entry; 33],
            })
            .to_string(),
        ),
    ] {
        reset_owner_signature_verification_count();
        let mut yielded_records = 0_usize;
        let result = parse_push_gossip(kind, &group_id_hex, &content)
            .map(|action| {
                verify_push_gossip(action, &group_id_hex, std::slice::from_ref(&owner_id))
            })
            .map(|action| match action {
                PushGossipAction::Upsert(records) => yielded_records += records.len(),
                PushGossipAction::Remove(removals) => yielded_records += removals.len(),
            });

        assert!(matches!(result, Err(AppError::InvalidPushGossip(_))));
        assert_eq!(owner_signature_verification_count(), 0);
        assert_eq!(yielded_records, 0);
    }
}

#[test]
fn malformed_push_gossip_entries_do_not_poison_valid_siblings() {
    let group_id_hex = "ef".repeat(32);
    let malformed = serde_json::json!({"platform": "bogus"});

    let mut second_add = valid_push_entry_json();
    second_add["leaf_index"] = serde_json::json!(2);
    let add = serde_json::json!({
        "v": PUSH_VERSION,
        "tokens": [valid_push_entry_json(), malformed.clone(), second_add],
    })
    .to_string();
    match parse_push_gossip(MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST, &group_id_hex, &add)
        .expect("the bounded array itself is structurally valid")
    {
        PushGossipAction::Upsert(records) => {
            assert_eq!(
                records
                    .iter()
                    .map(|record| record.leaf_index)
                    .collect::<Vec<_>>(),
                vec![1, 2]
            );
        }
        other => panic!("expected upsert action, got {other:?}"),
    }

    let mut second_removal = valid_push_removal_json();
    second_removal["leaf_index"] = serde_json::json!(2);
    let remove = serde_json::json!({
        "v": PUSH_VERSION,
        "removals": [valid_push_removal_json(), malformed, second_removal],
    })
    .to_string();
    match parse_push_gossip(
        MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL,
        &group_id_hex,
        &remove,
    )
    .expect("the bounded array itself is structurally valid")
    {
        PushGossipAction::Remove(removals) => {
            assert_eq!(
                removals
                    .iter()
                    .map(|removal| removal.leaf_index)
                    .collect::<Vec<_>>(),
                vec![1, 2]
            );
        }
        other => panic!("expected removal action, got {other:?}"),
    }
}

#[test]
fn identical_push_gossip_entries_are_deduplicated_before_verification() {
    let group_id_hex = "ef".repeat(32);
    let add = serde_json::json!({
        "v": PUSH_VERSION,
        "tokens": vec![valid_push_entry_json(); PUSH_MAX_GOSSIP_ENTRIES],
    })
    .to_string();
    let remove = serde_json::json!({
        "v": PUSH_VERSION,
        "removals": vec![valid_push_removal_json(); PUSH_MAX_GOSSIP_ENTRIES],
    })
    .to_string();

    match parse_push_gossip(MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST, &group_id_hex, &add)
        .expect("32 entries are within the message bound")
    {
        PushGossipAction::Upsert(records) => assert_eq!(records.len(), 1),
        other => panic!("expected upsert action, got {other:?}"),
    }
    match parse_push_gossip(
        MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL,
        &group_id_hex,
        &remove,
    )
    .expect("32 removals are within the message bound")
    {
        PushGossipAction::Remove(removals) => assert_eq!(removals.len(), 1),
        other => panic!("expected removal action, got {other:?}"),
    }
}

#[test]
fn normalized_relay_hint_duplicates_are_deduplicated_before_verification_and_apply() {
    let owner = Keys::generate();
    let owner_id = owner.public_key().to_hex();
    let group_id = cgka_traits::GroupId::new(vec![0xEF; 16]);
    let group_id_hex = hex::encode(group_id.as_slice());
    let server = "cd".repeat(32);
    let mut record = signed_token_record(&owner, &group_id_hex, 1, &server, 100);
    record.relay_hint = None;
    record.sign_owner(&owner).unwrap();

    let omitted_hint = serde_json::to_value(PushTokenGossipEntry::from_record(&record)).unwrap();
    let mut blank_hint = omitted_hint.clone();
    blank_hint["relay_hint"] = serde_json::json!(" \t");
    let payload = serde_json::json!({
        "v": PUSH_VERSION,
        "tokens": [omitted_hint, blank_hint],
    })
    .to_string();

    let dir = tempfile::tempdir().unwrap();
    marmot_account::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
    let message = ReceivedMessage {
        authority: None,
        message_id_hex: "11".repeat(32),
        source_message_id_hex: "22".repeat(32),
        sender: owner_id.clone(),
        sender_display_name: None,
        group_id,
        source_epoch: 1,
        retention: None,
        plaintext: payload,
        kind: MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST,
        tags: vec![vec!["v".to_owned(), PUSH_VERSION.to_owned()]],
        recorded_at: 1,
        received_at: 1,
    };

    reset_owner_signature_verification_count();
    app.ingest_push_gossip_message(
        "alice",
        &message,
        &[cgka_traits::engine::GroupMemberLeaf {
            member: cgka_traits::MemberId::new(owner.public_key().to_bytes().to_vec()),
            leaf_index: 1,
        }],
        ProtocolProfile::Current,
    )
    .unwrap();

    assert_eq!(
        owner_signature_verification_count(),
        1,
        "wire variants of one canonical record must verify only once"
    );
    let stored = app.group_push_tokens("alice", &group_id_hex).unwrap();
    assert_eq!(stored.len(), 1, "the canonical record applies only once");
    assert_eq!(stored[0].relay_hint, None);
}

#[test]
fn surrounding_relay_hint_whitespace_is_deduplicated_before_verification() {
    let owner = Keys::generate();
    let owner_id = owner.public_key().to_hex();
    let group_id_hex = hex::encode([0xEF; 16]);
    let record = signed_token_record(&owner, &group_id_hex, 1, &"cd".repeat(32), 100);
    let canonical = serde_json::to_value(PushTokenGossipEntry::from_record(&record)).unwrap();
    let mut padded = canonical.clone();
    padded["relay_hint"] = serde_json::json!(" \twss://relay.example\n");
    let payload = serde_json::json!({
        "v": PUSH_VERSION,
        "tokens": [canonical, padded],
    })
    .to_string();

    reset_owner_signature_verification_count();
    let action = verify_push_gossip(
        parse_push_gossip(
            MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST,
            &group_id_hex,
            &payload,
        )
        .unwrap(),
        &group_id_hex,
        std::slice::from_ref(&owner_id),
    );

    assert_eq!(
        owner_signature_verification_count(),
        1,
        "signed-record-equivalent relay hints must verify only once"
    );
    match action {
        PushGossipAction::Upsert(records) => {
            assert_eq!(records.len(), 1);
            assert_eq!(
                records[0].relay_hint.as_deref(),
                Some("wss://relay.example")
            );
        }
        other => panic!("expected upsert action, got {other:?}"),
    }
}

fn push_gossip_test_app(dir: &tempfile::TempDir) -> MarmotApp {
    marmot_account::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    MarmotApp::with_relay(dir.path(), "wss://relay.example")
}

fn push_gossip_message(
    sender: &Keys,
    group_id: &cgka_traits::GroupId,
    kind: u64,
    plaintext: String,
) -> ReceivedMessage {
    ReceivedMessage {
        authority: None,
        message_id_hex: "11".repeat(32),
        source_message_id_hex: "22".repeat(32),
        sender: sender.public_key().to_hex(),
        sender_display_name: None,
        group_id: group_id.clone(),
        source_epoch: 1,
        retention: None,
        plaintext,
        kind,
        tags: vec![vec!["v".to_owned(), PUSH_VERSION.to_owned()]],
        recorded_at: 1,
        received_at: 1,
    }
}

fn removal_payload(removals: &[&PushTokenRemovalRecord]) -> String {
    serde_json::to_string(&PushTokenRemovalPayload {
        v: PUSH_VERSION.to_owned(),
        removals: removals
            .iter()
            .map(|removal| PushTokenRemovalEntry::from_record(removal))
            .collect(),
    })
    .unwrap()
}

/// Any member can relay a stored tombstone in a kind 449 that recipients
/// verify under the group's owner-proof rules, legacy proof forms included. A
/// tombstone written before migration 0118 lists as local-only until the same
/// removal arrives again.
#[test]
fn stored_tombstones_relay_as_owner_verified_removals() {
    let owner = Keys::generate();
    let owner_id = owner.public_key().to_hex();
    let group_id = cgka_traits::GroupId::new(vec![0xEF; 16]);
    let group_id_hex = hex::encode(group_id.as_slice());
    let server = "cd".repeat(32);
    let current = signed_removal_record(&owner, &group_id_hex, 1, &server, 100);
    let mut raw_legacy = signed_removal_record(&owner, &group_id_hex, 2, &server, 100);
    sign_removal_record_raw_legacy(&mut raw_legacy, &group_id_hex, &owner);
    let leaves = [1, 2, 3].map(|leaf_index| cgka_traits::engine::GroupMemberLeaf {
        member: cgka_traits::MemberId::new(owner.public_key().to_bytes().to_vec()),
        leaf_index,
    });

    let dir = tempfile::tempdir().unwrap();
    let app = push_gossip_test_app(&dir);
    app.ingest_push_gossip_message(
        "alice",
        &push_gossip_message(
            &owner,
            &group_id,
            MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL,
            removal_payload(&[&current, &raw_legacy]),
        ),
        &leaves,
        ProtocolProfile::Legacy,
    )
    .unwrap();
    let earlier = signed_removal_record(&owner, &group_id_hex, 3, &server, 100);
    let mut local_only =
        crate::conversions::account_push_token_tombstone_from_removal(&group_id_hex, &earlier, 1)
            .unwrap();
    local_only.removal_proof = None;
    app.account_storage("alice")
        .unwrap()
        .app_storage()
        .apply_group_push_token_tombstone(&local_only)
        .unwrap();

    let stored = app
        .group_push_token_tombstones("alice", &group_id_hex)
        .unwrap();
    assert_eq!(stored.len(), 3);
    assert_eq!(
        stored[2].removal, None,
        "pre-0118 tombstones start local-only"
    );
    assert_eq!(stored[2].record_digest, local_only.record_digest);

    // A member relaying the same removal later makes it relayable here too.
    app.ingest_push_gossip_message(
        "alice",
        &push_gossip_message(
            &owner,
            &group_id,
            MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL,
            removal_payload(&[&earlier]),
        ),
        &leaves,
        ProtocolProfile::Current,
    )
    .unwrap();
    let stored = app
        .group_push_token_tombstones("alice", &group_id_hex)
        .unwrap();
    assert_eq!(stored.len(), 3);
    for (tombstone, original) in stored.iter().zip([&current, &raw_legacy, &earlier]) {
        let removal = tombstone.removal.as_ref().expect("tombstone is relayable");
        assert_eq!(
            removal, original,
            "the relayed removal is the owner's, unchanged"
        );
        assert_eq!(
            tombstone.record_digest,
            removal.record_digest(&group_id_hex).unwrap()
        );
    }

    // A recipient parses and verifies the relay exactly as it would the
    // owner's own kind 449.
    let relay = removal_payload(
        &stored
            .iter()
            .filter_map(|tombstone| tombstone.removal.as_ref())
            .collect::<Vec<_>>(),
    );
    let verified = |profile| match verify_push_gossip_for_profile(
        parse_push_gossip(
            MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL,
            &group_id_hex,
            &relay,
        )
        .unwrap(),
        &group_id_hex,
        std::slice::from_ref(&owner_id),
        profile,
    ) {
        PushGossipAction::Remove(removals) => removals,
        other => panic!("expected removals, got {other:?}"),
    };
    assert_eq!(
        verified(ProtocolProfile::Legacy),
        vec![current.clone(), raw_legacy, earlier.clone()]
    );
    assert_eq!(verified(ProtocolProfile::Current), vec![current, earlier]);
}

/// Read-back returns a record's stored digest only while the record's fields
/// still produce it. The record itself is always returned.
#[test]
fn stored_token_digests_are_checked_on_read_back() {
    let owner = Keys::generate();
    let group_id_hex = hex::encode([0xEF; 16]);
    let server = "cd".repeat(32);
    let dir = tempfile::tempdir().unwrap();
    let app = push_gossip_test_app(&dir);
    let storage = app.account_storage("alice").unwrap().app_storage();

    let matching = signed_token_record(&owner, &group_id_hex, 1, &server, 100);
    let stale = signed_token_record(&owner, &group_id_hex, 2, &server, 100);
    let mut placeholder = signed_token_record(&owner, &group_id_hex, 3, &server, 100);
    placeholder.token_fingerprint = "not-a-fingerprint".to_owned();
    for record in [&matching, &placeholder] {
        app.upsert_group_push_token("alice", record).unwrap();
    }
    let mut stale_row = crate::conversions::account_group_push_token_from_app(&stale);
    stale_row.record_digest = matching.record_digest().unwrap();
    storage.upsert_group_push_token(&stale_row).unwrap();

    let stored = app
        .stored_group_push_tokens("alice", &group_id_hex)
        .unwrap();
    let digests = stored
        .iter()
        .map(|stored| stored.record_digest.clone())
        .collect::<Vec<_>>();
    assert_eq!(
        digests,
        vec![Some(matching.record_digest().unwrap()), None, None]
    );
    assert_eq!(
        app.group_push_tokens("alice", &group_id_hex).unwrap(),
        vec![matching, stale, placeholder]
    );
}

fn stored_token(record: &GroupPushTokenRecord) -> StoredGroupPushToken {
    StoredGroupPushToken {
        record: record.clone(),
        record_digest: Some(record.record_digest().unwrap()),
    }
}

fn stored_tombstone(
    group_id_hex: &str,
    removal: &PushTokenRemovalRecord,
) -> StoredPushTokenTombstone {
    StoredPushTokenTombstone {
        record_digest: removal.record_digest(group_id_hex).unwrap(),
        removal: Some(removal.clone()),
    }
}

/// Published size bound of the group message carrying one list `content`.
fn list_published_len(
    intent: crate::messages::AppMessageIntent,
    sender_hex: &str,
    group_id_len: usize,
) -> usize {
    let event = crate::messages::build_inner_event(&intent, sender_hex, u64::MAX).unwrap();
    let inner = crate::messages::encode_inner_event(&event).unwrap();
    let published = lists::published_len_bound(
        cgka_traits::DEFAULT_CIPHERSUITE_ID,
        group_id_len,
        inner.len(),
    );
    let sealed_budget = (65_536 - 464) / 4 * 3;
    let sized_group_id = group_id_len + if group_id_len < 64 { 1 } else { 2 };
    let mls_overhead_at_limit = 43 + sized_group_id + 4 + 4 + 66 + 16;
    assert_eq!(
        published <= 65_536,
        inner.len() <= sealed_budget - 28 - mls_overhead_at_limit
    );
    published
}

/// A snapshot relays every stored record and tombstone exactly as its owner
/// signed it, so a recipient verifies the relay as it would the owner's own
/// update. A record whose stored digest its fields do not produce, and a
/// tombstone without its removal proof, are left out.
#[test]
fn push_gossip_lists_relay_stored_entries_unchanged() {
    let owner = Keys::generate();
    let owner_id = owner.public_key().to_hex();
    let relayer = Keys::generate().public_key().to_hex();
    let group_id_hex = hex::encode([0xEF; 16]);
    let server = "cd".repeat(32);
    let now = unix_now_ms();
    let records = [1, 2].map(|leaf| signed_token_record(&owner, &group_id_hex, leaf, &server, now));
    let removal = signed_removal_record(&owner, &group_id_hex, 3, &server, now);
    let mut unverified = stored_token(&signed_token_record(&owner, &group_id_hex, 4, &server, now));
    unverified.record_digest = None;
    let mut unsigned = stored_tombstone(
        &group_id_hex,
        &signed_removal_record(&owner, &group_id_hex, 5, &server, now),
    );
    unsigned.removal = None;

    let lists = push_gossip_lists(
        &[
            stored_token(&records[0]),
            unverified,
            stored_token(&records[1]),
        ],
        &[unsigned, stored_tombstone(&group_id_hex, &removal)],
        &relayer,
        16,
    )
    .unwrap();
    assert_eq!(
        (
            lists.unverified_records,
            lists.unsigned_tombstones,
            lists.oversized_entries
        ),
        (1, 1, 0)
    );
    assert_eq!((lists.token_lists.len(), lists.removal_lists.len()), (1, 1));

    let verified = |kind, content: &str| {
        verify_push_gossip_for_profile(
            parse_push_gossip(kind, &group_id_hex, content).unwrap(),
            &group_id_hex,
            std::slice::from_ref(&owner_id),
            ProtocolProfile::Current,
        )
    };
    let PushGossipAction::Upsert(upserts) =
        verified(MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST, &lists.token_lists[0])
    else {
        panic!("a token list upserts");
    };
    let signed = |record: &GroupPushTokenRecord| {
        (
            record.leaf_index,
            record.relay_hint.clone(),
            record.encrypted_token.clone(),
            record.owner_ts,
            record.owner_sig.clone(),
        )
    };
    assert_eq!(
        upserts.iter().map(signed).collect::<Vec<_>>(),
        records.iter().map(signed).collect::<Vec<_>>()
    );
    assert_eq!(
        verified(
            MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL,
            &lists.removal_lists[0]
        ),
        PushGossipAction::Remove(vec![removal])
    );
    assert_eq!(
        push_gossip_lists(&[], &[], &relayer, 16).unwrap(),
        lists::PushGossipLists::default(),
        "a device that holds nothing sends nothing"
    );
}

/// The widest record entry this crate stores: an escape-heavy relay hint of
/// `hint_len` characters, the widest leaf index and stamp.
fn widest_token(group_id_hex: &str, server_index: usize, hint_len: usize) -> StoredGroupPushToken {
    let hint = "\"\\\u{1}x"
        .chars()
        .cycle()
        .take(hint_len)
        .collect::<String>();
    let group_id = hex::decode(group_id_hex).unwrap();
    let member_id_hex = "ab".repeat(32);
    StoredGroupPushToken {
        record: GroupPushTokenRecord {
            group_id_hex: group_id_hex.to_owned(),
            member_id_hex: member_id_hex.clone(),
            leaf_index: u32::MAX,
            platform: PushPlatform::Apns,
            token_fingerprint: push_token_fingerprint(
                &group_id,
                &member_id_hex,
                PushPlatform::Apns,
                &[1],
            )
            .unwrap(),
            server_pubkey_hex: format!("{server_index:064x}"),
            relay_hint: Some(hint),
            encrypted_token: vec![0xFF; PUSH_ENCRYPTED_TOKEN_LEN],
            owner_ts: i64::MIN,
            owner_sig: "ef".repeat(64),
            updated_at_ms: 0,
        },
        record_digest: Some("00".repeat(32)),
    }
}

/// Each list fits the 64 KiB group message with at most 32 entries, packs as
/// many entries as fit, and keeps storage order. One entry too large for a
/// message on its own is left out; the largest one that fits is sent. Removals
/// hit the 32-entry cap before the byte budget.
#[test]
fn push_gossip_lists_split_worst_case_entries_by_size_and_count() {
    let sender = "ab".repeat(32);
    for group_id_len in [16, 32, 255] {
        let group_id_hex = hex::encode(vec![0xEF; group_id_len]);
        let tokens = (0..100)
            .map(|index| widest_token(&group_id_hex, index, (index * 211) % 4_000))
            .collect::<Vec<_>>();
        let lists = push_gossip_lists(&tokens, &[], &sender, group_id_len).unwrap();
        assert_eq!(lists.oversized_entries, 0);
        let parsed = lists
            .token_lists
            .iter()
            .map(|content| {
                serde_json::from_str::<PushTokenGossipPayload>(content)
                    .unwrap()
                    .tokens
            })
            .collect::<Vec<_>>();
        assert_eq!(
            parsed
                .iter()
                .flatten()
                .map(|entry| entry.server_pubkey_hex.clone())
                .collect::<Vec<_>>(),
            tokens
                .iter()
                .map(|stored| stored.record.server_pubkey_hex.clone())
                .collect::<Vec<_>>(),
            "every entry is sent once, in storage order"
        );
        for (index, content) in lists.token_lists.iter().enumerate() {
            let len = list_published_len(
                crate::messages::AppMessageIntent::PushTokenList {
                    version: PushGossipVersion::V1,
                    content: content.clone(),
                },
                &sender,
                group_id_len,
            );
            assert!(len <= 65_536, "list {index} is {len} bytes");
            assert!((1..=32).contains(&parsed[index].len()));
            if let Some(next) = parsed.get(index + 1).and_then(|next| next.first()) {
                let mut grown = parsed[index].clone();
                grown.push(next.clone());
                let grown = serde_json::to_string(&PushTokenGossipPayload {
                    v: PUSH_VERSION.to_owned(),
                    tokens: grown,
                })
                .unwrap();
                assert!(
                    list_published_len(
                        crate::messages::AppMessageIntent::PushTokenList {
                            version: PushGossipVersion::V1,
                            content: grown,
                        },
                        &sender,
                        group_id_len
                    ) > 65_536,
                    "list {index} could not take the next entry"
                );
            }
        }

        // The largest hint whose lone entry fits, by direct measurement.
        let alone = |hint_len| {
            let entry =
                PushTokenGossipEntry::from_record(&widest_token(&group_id_hex, 0, hint_len).record);
            let content = serde_json::to_string(&PushTokenGossipPayload {
                v: PUSH_VERSION.to_owned(),
                tokens: vec![entry],
            })
            .unwrap();
            list_published_len(
                crate::messages::AppMessageIntent::PushTokenList {
                    version: PushGossipVersion::V1,
                    content,
                },
                &sender,
                group_id_len,
            )
        };
        let (mut low, mut high) = (0_usize, 65_536);
        while low < high {
            let mid = (low + high).div_ceil(2);
            if alone(mid) <= 65_536 {
                low = mid
            } else {
                high = mid - 1
            }
        }
        let largest = widest_token(&group_id_hex, 1, low);
        let too_large = widest_token(&group_id_hex, 2, low + 1);
        assert!(alone(low + 1) > 65_536);
        let lists =
            push_gossip_lists(&[too_large, largest.clone()], &[], &sender, group_id_len).unwrap();
        assert_eq!(lists.oversized_entries, 1);
        assert_eq!(lists.token_lists.len(), 1);
        assert_eq!(
            serde_json::from_str::<PushTokenGossipPayload>(&lists.token_lists[0])
                .unwrap()
                .tokens,
            vec![PushTokenGossipEntry::from_record(&largest.record)]
        );
    }

    let group_id = [0xEF_u8; 16];
    let group_id_hex = hex::encode(group_id);
    let removals = (0..70)
        .map(|index| {
            let member_id_hex = "ab".repeat(32);
            let removal = PushTokenRemovalRecord {
                member_id_hex: member_id_hex.clone(),
                leaf_index: u32::MAX,
                platform: PushPlatform::Apns,
                token_fingerprint: push_token_fingerprint(
                    &group_id,
                    &member_id_hex,
                    PushPlatform::Apns,
                    &[1],
                )
                .unwrap(),
                server_pubkey_hex: format!("{index:064x}"),
                owner_ts: i64::MIN,
                owner_sig: "ef".repeat(64),
            };
            stored_tombstone(&group_id_hex, &removal)
        })
        .collect::<Vec<_>>();
    let lists = push_gossip_lists(&[], &removals, &sender, 16).unwrap();
    assert_eq!(
        lists
            .removal_lists
            .iter()
            .map(
                |content| serde_json::from_str::<PushTokenRemovalPayload>(content)
                    .unwrap()
                    .removals
                    .len()
            )
            .collect::<Vec<_>>(),
        vec![32, 32, 6]
    );
}

/// An announce carries the sender's own records and names, each once, its
/// own records, then the held records and tombstones they do not replace. A
/// record whose stored digest does not verify is left out; a tombstone without
/// its removal proof is still named.
#[test]
fn push_announce_names_what_the_sender_holds() {
    let owner = Keys::generate();
    let other = Keys::generate();
    let sender = owner.public_key().to_hex();
    let group_id_hex = hex::encode([0xEF; 16]);
    let server = "cd".repeat(32);
    let now = unix_now_ms();
    let own = signed_token_record(&owner, &group_id_hex, 1, &server, now);
    let replaced = signed_token_record(&owner, &group_id_hex, 1, &server, now - 1);
    let held = signed_token_record(&other, &group_id_hex, 2, &server, now);
    let mut unverified = stored_token(&signed_token_record(&other, &group_id_hex, 3, &server, now));
    unverified.record_digest = None;
    let removal = signed_removal_record(&other, &group_id_hex, 4, &server, now);
    let mut unsigned = stored_tombstone(
        &group_id_hex,
        &signed_removal_record(&other, &group_id_hex, 5, &server, now),
    );
    unsigned.removal = None;
    let replaced_removal = signed_removal_record(&owner, &group_id_hex, 1, &server, now - 2);
    let element = |digest: String| push_have_element(&digest).unwrap();

    let announce = push_announce(
        std::slice::from_ref(&own),
        &[
            stored_token(&held),
            stored_token(&replaced),
            unverified,
            stored_token(&held),
        ],
        &[
            stored_tombstone(&group_id_hex, &removal),
            stored_tombstone(&group_id_hex, &replaced_removal),
            unsigned.clone(),
        ],
        &sender,
        16,
    )
    .unwrap();
    let payload: PushTokenAnnouncePayload = serde_json::from_str(&announce.content).unwrap();
    assert_eq!(payload.v, PUSH_VERSION);
    assert_eq!(
        payload.tokens,
        vec![PushTokenGossipEntry::from_record(&own)]
    );
    assert_eq!(
        payload.have,
        vec![
            element(own.record_digest().unwrap()),
            element(held.record_digest().unwrap()),
            element(removal.record_digest(&group_id_hex).unwrap()),
            element(unsigned.record_digest.clone()),
        ]
    );
    assert!(payload.have.iter().all(|element| element.len() == 12));
    assert_eq!(
        (announce.listed, announce.unlisted, announce.unknown_digests),
        (4, 0, 1)
    );

    // A device with no record of its own announces `tokens: []`.
    let empty = push_announce(&[], &[], &[], &sender, 16).unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&empty.content).unwrap(),
        serde_json::json!({"v": PUSH_VERSION, "tokens": [], "have": []})
    );
}

/// A sender that holds more than fits names the prefix that keeps the
/// carrying group message within 64 KiB, own records first.
#[test]
fn push_announce_names_a_prefix_that_fits_64_kib() {
    let owner = Keys::generate();
    let sender = owner.public_key().to_hex();
    for group_id_len in [16, 32, 255] {
        let group_id_hex = hex::encode(vec![0xEF; group_id_len]);
        let own = signed_token_record(&owner, &group_id_hex, 1, &"cd".repeat(32), 100);
        let tombstones = (0..5_000_u64)
            .map(|index| StoredPushTokenTombstone {
                record_digest: hex::encode(Sha256::digest(index.to_be_bytes())),
                removal: None,
            })
            .collect::<Vec<_>>();
        let announce = push_announce(
            std::slice::from_ref(&own),
            &[],
            &tombstones,
            &sender,
            group_id_len,
        )
        .unwrap();
        assert_eq!(announce.listed + announce.unlisted, 5_001);
        assert!(announce.unlisted > 0);
        let payload: PushTokenAnnouncePayload = serde_json::from_str(&announce.content).unwrap();
        assert_eq!(payload.have.len(), announce.listed);
        assert!((1..=4_096).contains(&payload.have.len()));
        let own_digest = own.record_digest().unwrap();
        let mut expected = std::iter::once(&own_digest)
            .chain(tombstones.iter().map(|t| &t.record_digest))
            .map(|digest| BASE64_STANDARD.encode(hex::decode(&digest[..16]).unwrap()));
        for element in &payload.have {
            assert_eq!(element, &expected.next().unwrap());
        }
        let published = |content: String| {
            list_published_len(
                crate::messages::AppMessageIntent::PushTokenUpdate {
                    version: PushGossipVersion::V1,
                    content,
                },
                &sender,
                group_id_len,
            )
        };
        let len = published(announce.content.clone());
        assert!(len <= 65_536, "{len} bytes");
        let mut grown = payload;
        grown.have.push(expected.next().unwrap());
        assert!(
            published(serde_json::to_string(&grown).unwrap()) > 65_536,
            "the next element would not fit"
        );
    }
}

/// A kind 447 asks for repair as an announce, by the 8-byte digests its
/// `have` names, or as a request, an empty or missing `tokens` with no `have`, which
/// names nothing. A self-update without `have`, a `have` that is not an array
/// or holds more than 4,096 elements, and another version ask for nothing.
#[test]
fn repair_ask_reads_have_and_takes_a_request_as_an_empty_have() {
    let digest = "ab".repeat(32);
    let element = push_have_element(&digest).unwrap();
    let ask = |tokens: serde_json::Value, have: Option<serde_json::Value>| {
        let mut content = serde_json::json!({"v": PUSH_VERSION, "tokens": tokens});
        if let Some(have) = have {
            content["have"] = have;
        }
        parse_push_repair_ask(&content.to_string())
    };
    let entry = serde_json::json!([{"member_id_hex": "not checked here"}]);
    assert_eq!(ask(serde_json::json!([]), None), Some(PushHave::new()));
    assert_eq!(
        ask(serde_json::json!([]), Some(serde_json::json!([]))),
        Some(PushHave::new())
    );
    assert_eq!(
        ask(
            entry.clone(),
            Some(serde_json::json!([
                element,
                element,
                "not base64!",
                7,
                null,
                BASE64_STANDARD.encode([1_u8; 9]),
                BASE64_STANDARD.encode([1_u8; 7]),
            ]))
        ),
        Some(PushHave::from([push_have_prefix(&digest).unwrap()]))
    );
    let at_cap = vec![serde_json::json!(0); PUSH_MAX_HAVE_ENTRIES];
    assert_eq!(
        ask(
            serde_json::json!([]),
            Some(serde_json::Value::Array(at_cap))
        ),
        Some(PushHave::new())
    );

    assert_eq!(ask(entry, None), None, "a self-update");
    for have in [
        serde_json::json!("not an array"),
        serde_json::Value::Null,
        serde_json::json!({"0": element}),
        serde_json::json!(7),
        serde_json::Value::Array(vec![serde_json::json!(element); PUSH_MAX_HAVE_ENTRIES + 1]),
    ] {
        assert_eq!(ask(serde_json::json!([]), Some(have)), None);
    }
    assert_eq!(
        parse_push_repair_ask(
            &serde_json::json!({"v": "marmot-push-v2", "tokens": []}).to_string()
        ),
        None
    );
    assert_eq!(
        parse_push_repair_ask(r#"{"v": "marmot-push-v1"}"#),
        Some(PushHave::new()),
        "a missing `tokens` reads as an empty one"
    );
    assert_eq!(
        parse_push_repair_ask(r#"{"v": "marmot-push-v1", "tokens": {}}"#),
        None
    );
    assert_eq!(parse_push_repair_ask("not json"), None);
}

/// Inbound kind 447 decoding ignores `have`, whatever it holds, and applies
/// the announce's `tokens` as a self-update.
#[test]
fn inbound_announce_applies_its_tokens_and_ignores_have() {
    let owner = Keys::generate();
    let group_id_hex = hex::encode([0xEF; 16]);
    let record = signed_token_record(&owner, &group_id_hex, 1, &"cd".repeat(32), unix_now_ms());
    let entry = serde_json::to_value(PushTokenGossipEntry::from_record(&record)).unwrap();
    let element = push_have_element(&record.record_digest().unwrap()).unwrap();
    for have in [
        serde_json::json!([element]),
        serde_json::json!(["not base64", 7, null]),
        serde_json::json!("not an array"),
        serde_json::Value::Array(vec![serde_json::json!(element); PUSH_MAX_HAVE_ENTRIES + 1]),
    ] {
        let content =
            serde_json::json!({"v": PUSH_VERSION, "tokens": [entry], "have": have}).to_string();
        let PushGossipAction::Upsert(records) = verify_push_gossip_for_profile(
            parse_push_gossip(
                MARMOT_APP_EVENT_KIND_PUSH_TOKEN_UPDATE,
                &group_id_hex,
                &content,
            )
            .unwrap(),
            &group_id_hex,
            &[owner.public_key().to_hex()],
            ProtocolProfile::Current,
        ) else {
            panic!("an announce upserts its tokens");
        };
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].owner_sig, record.owner_sig);
    }
    let request = serde_json::json!({"v": PUSH_VERSION, "tokens": [], "have": []}).to_string();
    assert_eq!(
        parse_push_gossip(
            MARMOT_APP_EVENT_KIND_PUSH_TOKEN_UPDATE,
            &group_id_hex,
            &request
        )
        .unwrap(),
        PushGossipAction::Upsert(Vec::new())
    );
}

#[test]
fn mixed_entry_permutations_apply_the_same_valid_winner() {
    let owner = Keys::generate();
    let owner_id = owner.public_key().to_hex();
    let group_id = cgka_traits::GroupId::new(vec![0xEF; 16]);
    let group_id_hex = hex::encode(group_id.as_slice());
    let server = "cd".repeat(32);
    let older = signed_token_record(&owner, &group_id_hex, 1, &server, 100);
    let newer = signed_token_record(&owner, &group_id_hex, 1, &server, 200);
    let older_entry = serde_json::to_value(PushTokenGossipEntry::from_record(&older)).unwrap();
    let newer_entry = serde_json::to_value(PushTokenGossipEntry::from_record(&newer)).unwrap();
    let malformed = serde_json::json!({"platform": "bogus"});
    let payloads = [
        serde_json::json!({
            "v": PUSH_VERSION,
            "tokens": [
                older_entry.clone(),
                malformed.clone(),
                newer_entry.clone(),
                older_entry.clone(),
            ],
        })
        .to_string(),
        serde_json::json!({
            "v": PUSH_VERSION,
            "tokens": [newer_entry, older_entry.clone(), malformed, older_entry],
        })
        .to_string(),
    ];

    let mut winner_digests = Vec::new();
    for payload in payloads {
        let dir = tempfile::tempdir().unwrap();
        marmot_account::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let message = ReceivedMessage {
            authority: None,
            message_id_hex: "11".repeat(32),
            source_message_id_hex: "22".repeat(32),
            sender: owner_id.clone(),
            sender_display_name: None,
            group_id: group_id.clone(),
            source_epoch: 1,
            retention: None,
            plaintext: payload,
            kind: MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST,
            tags: vec![vec!["v".to_owned(), PUSH_VERSION.to_owned()]],
            recorded_at: 1,
            received_at: 1,
        };

        reset_owner_signature_verification_count();
        app.ingest_push_gossip_message(
            "alice",
            &message,
            &[cgka_traits::engine::GroupMemberLeaf {
                member: cgka_traits::MemberId::new(owner.public_key().to_bytes().to_vec()),
                leaf_index: 1,
            }],
            ProtocolProfile::Current,
        )
        .unwrap();
        assert_eq!(
            owner_signature_verification_count(),
            2,
            "two distinct valid records verify once each; malformed and duplicate entries do not"
        );
        let stored = app.group_push_tokens("alice", &group_id_hex).unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].owner_ts, 200);
        winner_digests.push(stored[0].record_digest().unwrap());
    }

    assert_eq!(winner_digests[0], winner_digests[1]);
}

#[test]
fn token_fingerprint_is_redacted_salted_and_stable() {
    let token = b"provider-token-secret";
    let group_a = [0x11_u8; 16];
    let group_b = [0x22_u8; 16];
    let member_a = "aa".repeat(32);
    let member_b = "bb".repeat(32);
    let fingerprint =
        push_token_fingerprint(&group_a, &member_a, PushPlatform::Fcm, token).unwrap();
    assert!(fingerprint.starts_with("sha256:"));
    assert_eq!(fingerprint.len(), "sha256:".len() + 24);
    assert!(!fingerprint.contains("provider"));
    assert_eq!(
        fingerprint,
        push_token_fingerprint(&group_a, &member_a, PushPlatform::Fcm, token).unwrap()
    );
    assert_ne!(
        fingerprint,
        push_token_fingerprint(&group_b, &member_a, PushPlatform::Fcm, token).unwrap()
    );
    assert_ne!(
        fingerprint,
        push_token_fingerprint(&group_a, &member_b, PushPlatform::Fcm, token).unwrap()
    );
    let local_fp = local_push_token_fingerprint(&member_a, PushPlatform::Fcm, token).unwrap();
    assert_ne!(fingerprint, local_fp);
    assert_ne!(
        local_fp,
        local_push_token_fingerprint(&member_b, PushPlatform::Fcm, token).unwrap()
    );
    let mut unsalted = Sha256::new();
    unsalted.update([PushPlatform::Fcm.platform_byte()]);
    unsalted.update(token);
    let unsalted_fp = format!("sha256:{}", &hex::encode(unsalted.finalize())[..24]);
    assert_ne!(fingerprint, unsalted_fp);
    assert_ne!(local_fp, unsalted_fp);
}

#[test]
fn token_fingerprint_validation_rejects_uppercase_hex() {
    assert!(validate_fingerprint("sha256:0123456789abcdef01234567").is_ok());
    assert!(validate_fingerprint("sha256:0123456789ABCDEF01234567").is_err());
}

fn timeline_target(kind: u64, plaintext: &str) -> TimelineMessageTarget {
    TimelineMessageTarget {
        sender: "bb".repeat(32),
        plaintext: plaintext.to_owned(),
        kind,
        deleted: false,
        invalidated: false,
        thread_message: false,
    }
}

fn received_reaction(emoji: &str, target_message_id: &str) -> ReceivedMessage {
    ReceivedMessage {
        authority: None,
        message_id_hex: "ff".repeat(32),
        source_message_id_hex: "ff".repeat(32),
        sender: "bb".repeat(32),
        sender_display_name: None,
        group_id: cgka_traits::GroupId::new(vec![0xEE; 32]),
        source_epoch: 1,
        retention: None,
        plaintext: emoji.to_owned(),
        kind: MARMOT_APP_EVENT_KIND_REACTION,
        tags: vec![vec![EVENT_REF_TAG.to_owned(), target_message_id.to_owned()]],
        recorded_at: 0,
        received_at: 0,
    }
}

fn received_chat(plaintext: &str, tags: Vec<Vec<String>>) -> ReceivedMessage {
    ReceivedMessage {
        authority: None,
        message_id_hex: "ee".repeat(32),
        source_message_id_hex: "ee".repeat(32),
        sender: "bb".repeat(32),
        sender_display_name: None,
        group_id: cgka_traits::GroupId::new(vec![0xEE; 32]),
        source_epoch: 1,
        retention: None,
        plaintext: plaintext.to_owned(),
        kind: cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT,
        tags,
        recorded_at: 0,
        received_at: 0,
    }
}

#[test]
fn mention_classification_uses_receiver_p_tag() {
    let receiver = "aa".repeat(32);
    let message = received_chat(
        "hi",
        vec![vec![
            "p".to_owned(),
            receiver.clone(),
            "wss://relay.example".to_owned(),
        ]],
    );

    assert!(message_mentions_account(&message, &receiver));
}

#[test]
fn mention_classification_normalizes_npub_p_tags() {
    let receiver = nostr::prelude::Keys::generate().public_key().to_hex();
    let npub = crate::npub_for_account_id(&receiver).unwrap();
    let message = received_chat("hi", vec![vec!["p".to_owned(), npub]]);

    assert!(message_mentions_account(&message, &receiver));
}

#[test]
fn mention_classification_uses_inline_nip27_entities() {
    let receiver = nostr::prelude::Keys::generate().public_key().to_hex();
    let npub = crate::npub_for_account_id(&receiver).unwrap();
    let nprofile = crate::nprofile_for_account_id(&receiver, &[]).unwrap();

    // NIP-27 `nostr:` URIs carry bech32 entities (npub/nprofile), which the
    // markdown tokenizer renders as mentions.
    for token in [npub.as_str(), nprofile.as_str()] {
        let message = received_chat(&format!("hi nostr:{token}"), Vec::new());
        assert!(
            message_mentions_account(&message, &receiver),
            "mention token form failed: {token}"
        );
    }

    // `nostr:<raw-hex>` is not a NIP-21 URI, so the tokenizer leaves it as
    // literal text and it is not classified as a mention (mdk#617).
    let raw_hex = received_chat(&format!("hi nostr:{receiver}"), Vec::new());
    assert!(!message_mentions_account(&raw_hex, &receiver));
}

#[test]
fn mention_classification_ignores_plain_preview_text() {
    let receiver = "aa".repeat(32);
    let message = received_chat(&format!("hi {receiver}"), Vec::new());

    assert!(!message_mentions_account(&message, &receiver));
}

#[test]
fn mention_classification_ignores_non_chat_p_tags() {
    let receiver = "aa".repeat(32);
    let mut message = received_chat("👍", vec![vec!["p".to_owned(), receiver.clone()]]);
    message.kind = cgka_traits::app_event::MARMOT_APP_EVENT_KIND_REACTION;

    assert!(!message_mentions_account(&message, &receiver));
}

#[test]
fn mention_classification_covers_bare_npub_mention() {
    // The form clients actually emit is the bare `@npub1…` handle (no
    // `nostr:` scheme and no `p`-tag). It must still classify as a mention so
    // `is_mention` / unread-mention surfaces fire. Regression for
    // mdk#617.
    let receiver = nostr::prelude::Keys::generate().public_key().to_hex();
    let npub = crate::npub_for_account_id(&receiver).unwrap();

    let message = received_chat(&format!("hey @{npub} ping"), Vec::new());
    assert!(message_mentions_account(&message, &receiver));

    // A bare `@npub1…` for a different account is not a mention of `receiver`.
    let other = nostr::prelude::Keys::generate().public_key().to_hex();
    let other_npub = crate::npub_for_account_id(&other).unwrap();
    let other_message = received_chat(&format!("hey @{other_npub} ping"), Vec::new());
    assert!(!message_mentions_account(&other_message, &receiver));
}

#[test]
fn mention_classification_uses_p_tag_for_mentions_beyond_inline_scan_cap() {
    let receiver = nostr::prelude::Keys::generate().public_key().to_hex();
    let npub = crate::npub_for_account_id(&receiver).unwrap();
    let cap = crate::messages::MAX_MARKDOWN_MENTION_SCAN_BYTES;
    let plaintext = format!("{} @{npub}", "a".repeat(cap + 1));

    // The inline fallback intentionally scans only the bounded prefix. A
    // mention beyond that prefix is classified only when the sender supplied
    // the NIP-27 p-tag; this keeps receive-side notification parsing bounded.
    assert!(!message_text_mentions_account(
        MARMOT_APP_EVENT_KIND_CHAT,
        &plaintext,
        &[],
        &receiver,
    ));
    assert!(message_text_mentions_account(
        MARMOT_APP_EVENT_KIND_CHAT,
        &plaintext,
        &[vec![PUBKEY_REF_TAG.to_owned(), receiver.clone()]],
        &receiver,
    ));
}

#[test]
fn mention_notification_suppresses_self_mentions() {
    let receiver = "aa".repeat(32);
    let message = received_chat("hi", vec![vec!["p".to_owned(), receiver.clone()]]);

    assert!(notification_is_mention(&message, &receiver, false));
    assert!(!notification_is_mention(&message, &receiver, true));
}

/// A mute also suppresses direct mentions. Unmuting restores ordinary traffic.
#[test]
fn muted_chat_live_event_resolver_suppresses_direct_mentions() {
    let dir = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(dir.path());
    let account = home.create_account("alice").unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
    let receiver = account.account_id_hex;
    let sender = "bb".repeat(32);
    let group = "ee".repeat(32);
    let mut resolver = NotificationResolver::default();
    seed_group_state_resolver(&app, &mut resolver, "alice", &group, Some(&sender), true);

    for tags in [vec![], vec![vec!["p".to_owned(), receiver.clone()]]] {
        let event = MarmotAppEvent::MessageReceived(RuntimeMessageReceived {
            account_id_hex: receiver.clone(),
            account_label: "alice".to_owned(),
            message: received_chat("hi", tags),
        });
        assert_eq!(
            notification_update_from_event_cached(&app, &mut resolver, &event).unwrap(),
            None
        );
    }

    app.clear_chat_muted("alice", &group).unwrap();
    let event = MarmotAppEvent::MessageReceived(RuntimeMessageReceived {
        account_id_hex: receiver,
        account_label: "alice".to_owned(),
        message: received_chat("ordinary after unmute", vec![]),
    });
    assert!(
        notification_update_from_event_cached(&app, &mut resolver, &event)
            .unwrap()
            .is_some()
    );
}

/// A thread message notifies like kind 9, with its text as the preview, and
/// is a mention when it mentions the account. A kind-1111 event without a
/// parent stays a silent custom event, and the agent's words in a thread under
/// its own agent item never notify (marmot-agents D-122).
#[test]
fn thread_messages_notify_and_mention_like_chat() {
    let dir = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(dir.path());
    let account = home.create_account("alice").unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
    let receiver = account.account_id_hex;
    let sender = "bb".repeat(32);
    let group = "ee".repeat(32);
    let mut resolver = NotificationResolver::default();
    seed_group_state_resolver(&app, &mut resolver, "alice", &group, Some(&sender), false);
    let thread_message = |tags: &[&[&str]]| ReceivedMessage {
        kind: cgka_traits::NIP22_COMMENT_KIND,
        ..received_chat(
            "in the thread",
            tags.iter()
                .map(|tag| tag.iter().map(|value| (*value).to_owned()).collect())
                .collect(),
        )
    };
    let parent = "cc".repeat(32);
    for (name, message, expected) in [
        (
            "Linux thread message",
            thread_message(&[&["e", &parent], &["k", "9"]]),
            Some(false),
        ),
        (
            "mention in a thread",
            thread_message(&[
                &["E", &parent],
                &["K", "9"],
                &["e", &parent],
                &["k", "9"],
                &["p", &receiver],
            ]),
            Some(true),
        ),
        (
            "kind 1111 without a parent",
            thread_message(&[&["E", &parent], &["p", &receiver]]),
            None,
        ),
        (
            "the agent's words under its own item, even with a mention",
            thread_message(&[
                &["E", &parent, "", &sender],
                &["K", "1201"],
                &["P", &sender],
                &["e", &parent, "", &sender],
                &["k", "1201"],
                &["p", &sender],
                &["p", &receiver],
            ]),
            None,
        ),
        (
            "a comment under another author's item",
            thread_message(&[
                &["E", &parent, "", &receiver],
                &["K", "1201"],
                &["P", &receiver],
                &["e", &parent, "", &receiver],
                &["k", "1201"],
            ]),
            Some(false),
        ),
    ] {
        let event = MarmotAppEvent::MessageReceived(RuntimeMessageReceived {
            account_id_hex: receiver.clone(),
            account_label: "alice".to_owned(),
            message,
        });
        assert_eq!(
            notification_event_notifies(&event),
            expected.is_some(),
            "{name}"
        );
        let update = notification_update_from_event_cached(&app, &mut resolver, &event).unwrap();
        assert_eq!(
            update.as_ref().map(|update| update.is_mention),
            expected,
            "{name}"
        );
        if let Some(update) = update {
            assert_eq!(
                update.preview_text.as_deref(),
                Some("in the thread"),
                "{name}"
            );
        }
    }
}

#[test]
fn group_invite_notification_is_not_a_mention() {
    let dir = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(dir.path());
    let account = home.create_account("alice").unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
    let group_id = cgka_traits::GroupId::new(vec![0xEE; 32]);

    let update = notification_update_from_group_join(
        &app,
        &mut NotificationResolver::default(),
        "alice",
        &account.account_id_hex,
        &group_id,
    )
    .unwrap()
    .expect("unblocked invitation produces a notification");

    assert!(matches!(update.trigger, NotificationTrigger::GroupInvite));
    assert_eq!(update.traffic_class, NotificationTrafficClass::Standard);
    assert!(!update.is_mention);
}

#[test]
fn notification_dm_projection() {
    let dir = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
    let account = app.account_home().create_account("alice").unwrap();
    let local = &account.account_id_hex;
    let actor = Keys::generate().public_key().to_hex();
    let mut message = received_chat("hello", vec![]);
    message.sender = actor.clone();
    app.set_local_notifications_enabled("alice", true).unwrap();
    let mut state = app.load_state("alice").unwrap();
    let group_id = message.group_id.clone();
    let group_id_hex = hex::encode(group_id.as_slice());
    let events = [
        MarmotAppEvent::MessageReceived(RuntimeMessageReceived {
            account_id_hex: local.clone(),
            account_label: "alice".to_owned(),
            message,
        }),
        MarmotAppEvent::GroupJoined {
            account_id_hex: local.clone(),
            account_label: "alice".to_owned(),
            group_id: group_id.clone(),
        },
        MarmotAppEvent::GroupEvent(RuntimeGroupEvent {
            account_id_hex: local.clone(),
            account_label: "alice".to_owned(),
            event: group_state_event(
                group_id,
                Some(&actor),
                cgka_traits::engine::GroupStateChange::AdminAdded {
                    member: member_id_from_hex(local),
                },
            ),
        }),
    ];
    for (name, members, pending, expected) in [
        (Some(""), Some(2), false, true),
        (Some(" \t"), Some(2), true, true),
        (Some("Team"), Some(2), false, false),
        (Some(""), Some(3), false, false),
        (Some(""), Some(1), false, false),
        (Some(""), None, false, false),
        (None, None, false, false),
    ] {
        let mut group = AppGroupRecord::new(
            group_id_hex.clone(),
            crate::AppGroupNostrRoutingComponent::new(
                cgka_traits::NostrRoutingV1::new(
                    [0xEE; 32],
                    vec!["wss://relay.example".to_owned()],
                )
                .unwrap(),
            )
            .unwrap(),
            name.unwrap_or_default().to_owned(),
            String::new(),
            crate::AppGroupImageInput::default(),
            crate::AppGroupAdminPolicyComponent::new(Vec::new()),
            crate::AppGroupMessageRetentionComponent::disabled(),
        );
        group.welcomer_account_id_hex = Some(actor.clone());
        group.member_count = members;
        group.pending_confirmation = pending;
        state.groups = name.map(|_| group).into_iter().collect();
        app.save_state(&state).unwrap();
        let mut resolver = NotificationResolver::default();
        for event in &events {
            let update = notification_update_from_event_cached(&app, &mut resolver, event).unwrap();
            if name.is_none() && matches!(event, MarmotAppEvent::MessageReceived(_)) {
                assert_eq!(update, None, "messages from unknown groups are suppressed");
                continue;
            }
            if name.is_some() && !pending && matches!(event, MarmotAppEvent::GroupJoined { .. }) {
                assert_eq!(update, None, "a confirmed join is no invitation");
                continue;
            }
            let update = update.expect("eligible notification");
            assert_eq!(
                update.is_dm, expected,
                "{name:?} {members:?} {pending} {event:?}"
            );
        }
    }
}

// #639: the per-batch NotificationResolver caches the raw directory-derived user
// (display_name from the directory, or None). The per-message sender-display-name
// fallback must apply to the RETURNED clone only, never mutate the cache — so two
// messages from the same sender (whose directory entry has no name) each get
// their OWN fallback rather than the first message's leaking to the second.
#[test]
fn resolver_sender_display_name_fallback_is_per_message_not_cached() {
    let dir = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
    let sender = "cc".repeat(32);

    let mut resolver = NotificationResolver::default();
    // Pre-seed the cache as an absent directory entry would (no display name), so
    // the resolver serves this cached user and never queries `app`.
    resolver.users.insert(
        sender.clone(),
        NotificationUser {
            account_id_hex: sender.clone(),
            display_name: None,
            picture_url: None,
        },
    );

    let mut first = received_chat("hi", vec![]);
    first.sender = sender.clone();
    first.sender_display_name = Some("Name From First".to_owned());
    let user_first = notification_user_from_message(&app, &mut resolver, &first).unwrap();
    assert_eq!(user_first.display_name.as_deref(), Some("Name From First"));

    let mut second = received_chat("yo", vec![]);
    second.sender = sender.clone();
    second.sender_display_name = Some("Name From Second".to_owned());
    let user_second = notification_user_from_message(&app, &mut resolver, &second).unwrap();
    // Gets its OWN fallback, not the first message's.
    assert_eq!(
        user_second.display_name.as_deref(),
        Some("Name From Second")
    );
    // The cached user is untouched (still no display name).
    assert_eq!(resolver.users[&sender].display_name, None);
}

#[test]
fn reaction_message_carries_emoji_and_resolved_target_preview() {
    let target = timeline_target(
        cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT,
        "the original message",
    );
    let reaction = received_reaction("  👍  ", &"aa".repeat(32));

    let (emoji, preview) = reaction_notification_fields(&reaction, Some(&target));

    // Emoji is trimmed; preview comes from the resolved live target row.
    assert_eq!(emoji.as_deref(), Some("👍"));
    assert_eq!(preview.as_deref(), Some("the original message"));
}

#[test]
fn reaction_to_deleted_target_yields_emoji_but_no_preview() {
    // The author reacted to a message that was later deleted. The timeline row
    // is kept (deleted = true, plaintext cleared) so authorship still verifies
    // and the author is notified, but the preview is suppressed — the original
    // text must never reach a lock-screen notification.
    let mut target = timeline_target(
        cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT,
        "the original message",
    );
    target.deleted = true;
    let reaction = received_reaction("👍", &"aa".repeat(32));

    let (emoji, preview) = reaction_notification_fields(&reaction, Some(&target));

    assert_eq!(emoji.as_deref(), Some("👍"));
    assert_eq!(preview, None);
}

#[test]
fn reaction_to_invalidated_target_yields_emoji_but_no_preview() {
    // The reacted-to message was convergence-invalidated (losing branch) but
    // kept as a tombstone. Notify with the emoji, never leak its preview.
    let mut target = timeline_target(
        cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT,
        "the original message",
    );
    target.invalidated = true;
    let reaction = received_reaction("❤️", &"aa".repeat(32));

    let (emoji, preview) = reaction_notification_fields(&reaction, Some(&target));

    assert_eq!(emoji.as_deref(), Some("❤️"));
    assert_eq!(preview, None);
}

#[test]
fn reaction_with_unresolvable_target_yields_emoji_but_no_preview() {
    // A truly-absent target (e.g. retention-pruned) is dropped at the caller
    // (`notification_update_from_message` returns `Ok(None)` because authorship
    // can't be verified). This pure helper, given `None`, still yields the
    // emoji with no preview.
    let reaction = received_reaction("❤️", &"aa".repeat(32));
    let (emoji, preview) = reaction_notification_fields(&reaction, None);
    assert_eq!(emoji.as_deref(), Some("❤️"));
    assert_eq!(preview, None);
}

#[test]
fn reaction_with_blank_content_yields_no_emoji() {
    let target = timeline_target(
        cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT,
        "original",
    );
    let reaction = received_reaction("   ", &"aa".repeat(32));
    let (emoji, preview) = reaction_notification_fields(&reaction, Some(&target));
    assert_eq!(emoji, None);
    // Preview still resolves even when the emoji is blank.
    assert_eq!(preview.as_deref(), Some("original"));
}

#[test]
fn normal_message_yields_no_reaction_fields() {
    let mut message = received_reaction("ignored", &"aa".repeat(32));
    message.kind = cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT;
    let target = timeline_target(
        cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT,
        "original",
    );
    let (emoji, preview) = reaction_notification_fields(&message, Some(&target));
    assert_eq!(emoji, None);
    assert_eq!(preview, None);
}

#[test]
fn state_change_kinds_remain_non_notifiable() {
    use cgka_traits::app_event::{
        MARMOT_APP_EVENT_KIND_AGENT_STREAM_START, MARMOT_APP_EVENT_KIND_DELETE,
        MARMOT_APP_EVENT_KIND_EDIT, MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
    };

    assert!(notification_traffic(MARMOT_APP_EVENT_KIND_DELETE, &[]).is_none());
    assert!(notification_traffic(MARMOT_APP_EVENT_KIND_EDIT, &[]).is_none());
    assert!(notification_traffic(MARMOT_APP_EVENT_KIND_GROUP_SYSTEM, &[]).is_none());
    assert!(notification_traffic(MARMOT_APP_EVENT_KIND_AGENT_STREAM_START, &[]).is_none());
}

#[test]
fn notification_traffic_class_is_deterministic_from_the_wire_kind() {
    use cgka_traits::app_event::{
        MARMOT_APP_EVENT_KIND_AGENT_ITEM, MARMOT_APP_EVENT_KIND_AGENT_REQUEST,
        MARMOT_APP_EVENT_KIND_AGENT_STREAM_START, MARMOT_APP_EVENT_KIND_CHAT,
        MARMOT_APP_EVENT_KIND_EDIT, MARMOT_APP_EVENT_KIND_REACTION,
    };

    // An agent item is a candidate, decided against its stored latest version.
    assert_eq!(
        notification_traffic(MARMOT_APP_EVENT_KIND_AGENT_ITEM, &[]),
        Some(NotificationTrafficClass::Standard),
    );
    // An edit is one only when it carries a version of an item that alerts.
    assert_eq!(
        notification_traffic(
            MARMOT_APP_EVENT_KIND_EDIT,
            &agent_item_tags("approval", "waiting", 2)
        ),
        Some(NotificationTrafficClass::Standard),
    );
    assert_eq!(
        notification_traffic(
            MARMOT_APP_EVENT_KIND_EDIT,
            &agent_item_tags("tool", "running", 2)
        ),
        None,
    );
    assert_eq!(
        notification_traffic(MARMOT_APP_EVENT_KIND_AGENT_REQUEST, &[]),
        None
    );
    assert_eq!(
        notification_traffic(MARMOT_APP_EVENT_KIND_CHAT, &[]),
        Some(NotificationTrafficClass::Standard),
    );
    assert_eq!(
        notification_traffic(
            MARMOT_APP_EVENT_KIND_CHAT,
            &[vec!["turn".to_owned(), "t-1".to_owned()]]
        ),
        Some(NotificationTrafficClass::Standard),
    );
    assert_eq!(
        notification_traffic(
            MARMOT_APP_EVENT_KIND_CHAT,
            &[
                vec!["turn".to_owned(), "t-1".to_owned()],
                vec!["phase".to_owned(), "commentary".to_owned()],
            ]
        ),
        None,
        "the agent's remarks during a turn do not alert (D-078)",
    );
    assert_eq!(
        notification_traffic(MARMOT_APP_EVENT_KIND_REACTION, &[]),
        Some(NotificationTrafficClass::Standard),
    );
    assert_eq!(
        notification_traffic(MARMOT_APP_EVENT_KIND_AGENT_STREAM_START, &[]),
        None,
    );
    assert_eq!(notification_traffic(u64::MAX, &[]), None);
}

#[test]
fn poll_notification_alerts_without_exposing_question_or_options() {
    assert_eq!(
        notification_traffic(MARMOT_APP_EVENT_KIND_POLL, &[]),
        Some(NotificationTrafficClass::Standard)
    );
    assert_eq!(
        preview_text_for_kind(MARMOT_APP_EVENT_KIND_POLL, "Where should we meet?"),
        None
    );
}

/// A device-group kind neither alerts nor previews, even as a reaction's
/// target, so its content never reaches a notification.
#[test]
fn device_group_kinds_never_notify_or_preview() {
    for kind in [457, 458, 459, 460, 461, 473, 475, 476] {
        assert_eq!(notification_traffic(kind, &[]), None);
        assert_eq!(preview_text_for_kind(kind, "{\"v\":1}"), None);
    }
}

fn agent_item_tags(item_type: &str, state: &str, version: u64) -> Vec<Vec<String>> {
    [
        ["v", &version.to_string()],
        ["state", state],
        ["title", "Allow this command?"],
        ["harness", "codex"],
        ["item_id", "call-1"],
        ["seq", "4"],
        [
            "fields",
            &format!(r#"{{"type":"{item_type}","body":{{}}}}"#),
        ],
    ]
    .iter()
    .map(|tag| tag.iter().map(|part| (*part).to_owned()).collect())
    .collect()
}

struct AgentNotifications {
    _dir: tempfile::TempDir,
    app: MarmotApp,
    resolver: NotificationResolver,
    account_label: &'static str,
    account_id_hex: String,
    agent: String,
    group_id_hex: String,
}

impl AgentNotifications {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let account_label = "alice";
        let account_id_hex = app
            .account_home()
            .create_account(account_label)
            .unwrap()
            .account_id_hex;
        let agent = "bb".repeat(32);
        let group_id_hex = "ee".repeat(32);
        let mut resolver = NotificationResolver::default();
        seed_group_state_resolver(
            &app,
            &mut resolver,
            account_label,
            &group_id_hex,
            Some(&agent),
            false,
        );
        Self {
            _dir: dir,
            app,
            resolver,
            account_label,
            account_id_hex,
            agent,
            group_id_hex,
        }
    }

    /// Receive from now on in another chat with the same agent.
    fn move_to_chat(&mut self, group_id_hex: &str) {
        seed_group_state_resolver(
            &self.app,
            &mut self.resolver,
            self.account_label,
            group_id_hex,
            Some(&self.agent),
            false,
        );
        self.group_id_hex = group_id_hex.to_owned();
    }

    /// Store an event as ingress does, then hand its `MessageReceived` to
    /// notification resolution.
    fn receive(
        &mut self,
        id: &str,
        kind: u64,
        tags: Vec<Vec<String>>,
        content: &str,
        at: u64,
    ) -> Option<NotificationUpdate> {
        self.app
            .account_storage(self.account_label)
            .unwrap()
            .app_storage()
            .record_app_event(&storage_sqlite::StoredAppEvent {
                group_id_hex: self.group_id_hex.clone(),
                message_id_hex: id.to_owned(),
                source_message_id_hex: Some(id.to_owned()),
                source_epoch: Some(1),
                direction: "received".to_owned(),
                sender: self.agent.clone(),
                plaintext: content.to_owned(),
                kind,
                tags: tags.clone(),
                recorded_at: at,
                received_at: at,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
        let message = RuntimeMessageReceived {
            account_id_hex: self.account_id_hex.clone(),
            account_label: self.account_label.to_owned(),
            message: ReceivedMessage {
                authority: None,
                message_id_hex: id.to_owned(),
                source_message_id_hex: id.to_owned(),
                sender: self.agent.clone(),
                sender_display_name: Some("Agent".to_owned()),
                group_id: cgka_traits::GroupId::new(hex::decode(&self.group_id_hex).unwrap()),
                source_epoch: 1,
                retention: None,
                plaintext: content.to_owned(),
                kind,
                tags,
                recorded_at: at,
                received_at: at,
            },
        };
        notification_update_from_message(&self.app, &mut self.resolver, &message).unwrap()
    }
}

fn edit_of(target: &str, tags: Vec<Vec<String>>) -> Vec<Vec<String>> {
    let mut edit = vec![vec![EVENT_REF_TAG.to_owned(), target.to_owned()]];
    edit.extend(tags);
    edit
}

#[test]
fn an_agent_item_alerts_only_while_a_person_is_needed_or_when_its_turn_failed() {
    use cgka_traits::app_event::MARMOT_APP_EVENT_KIND_AGENT_ITEM;

    let mut chat = AgentNotifications::new();
    let mut index = 0u8;
    for item_type in ["approval", "question", "turn", "tool", "plan", "notice"] {
        for state in [
            "running",
            "waiting",
            "done",
            "failed",
            "declined",
            "cancelled",
        ] {
            index += 1;
            let id = format!("{index:02x}").repeat(32);
            let update = chat.receive(
                &id,
                MARMOT_APP_EVENT_KIND_AGENT_ITEM,
                agent_item_tags(item_type, state, 1),
                "Allow `ls`?",
                10,
            );
            let alerts = matches!(
                (item_type, state),
                ("approval" | "question", "waiting") | ("turn", "failed")
            );
            assert_eq!(update.is_some(), alerts, "{item_type} {state}");
            if let Some(update) = update {
                assert_eq!(update.traffic_class, NotificationTrafficClass::Standard);
                assert_eq!(update.message_id_hex.as_deref(), Some(id.as_str()));
                // The content is the plain rendering.
                assert_eq!(update.preview_text.as_deref(), Some("Allow `ls`?"));
                assert!(!update.is_mention);
            }
        }
    }
}

#[test]
fn an_agent_item_edit_alerts_only_as_the_items_latest_version() {
    use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_AGENT_ITEM, MARMOT_APP_EVENT_KIND_EDIT};

    let mut chat = AgentNotifications::new();
    let item = "a1".repeat(32);
    assert!(
        chat.receive(
            &item,
            MARMOT_APP_EVENT_KIND_AGENT_ITEM,
            agent_item_tags("turn", "running", 1),
            "Working",
            10,
        )
        .is_none()
    );
    // The turn ends failed: that edit alerts, under the item's own key.
    let failed = chat
        .receive(
            &"a2".repeat(32),
            MARMOT_APP_EVENT_KIND_EDIT,
            edit_of(&item, agent_item_tags("turn", "failed", 3)),
            "Failed",
            11,
        )
        .expect("a failed turn alerts");
    assert_eq!(failed.message_id_hex.as_deref(), Some(item.as_str()));
    assert_eq!(
        failed.notification_key,
        format!(
            "message:{}:{}:{item}",
            chat.account_id_hex, chat.group_id_hex
        )
    );
    assert_eq!(failed.preview_text.as_deref(), Some("Failed"));
    // An older version that alerts too, arriving late, is not the item's state.
    assert!(
        chat.receive(
            &"a3".repeat(32),
            MARMOT_APP_EVENT_KIND_EDIT,
            edit_of(&item, agent_item_tags("turn", "failed", 2)),
            "Failed earlier",
            12,
        )
        .is_none()
    );
    // Another member's edit naming the item's version changes nothing and
    // does not alert again under the agent's item.
    let agent = std::mem::replace(&mut chat.agent, "cc".repeat(32));
    assert!(
        chat.receive(
            &"a4".repeat(32),
            MARMOT_APP_EVENT_KIND_EDIT,
            edit_of(&item, agent_item_tags("turn", "failed", 3)),
            "Failed again",
            13,
        )
        .is_none()
    );
    chat.agent = agent;
}

/// An edit that arrives before its item, or whose item this member joined too
/// late to read, alerts as the item it shows (marmot-agents D-124). The item
/// arriving later announces the same version, under the same delivery key, so
/// the subscription shows it once.
#[test]
fn an_agent_item_whose_edit_came_first_alerts_from_the_edit() {
    use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_AGENT_ITEM, MARMOT_APP_EVENT_KIND_EDIT};

    let mut chat = AgentNotifications::new();
    let item = "b1".repeat(32);
    let held = chat
        .receive(
            &"b2".repeat(32),
            MARMOT_APP_EVENT_KIND_EDIT,
            edit_of(&item, agent_item_tags("approval", "waiting", 2)),
            "Allow?",
            11,
        )
        .expect("the held version is waiting for a person");
    assert_eq!(held.message_id_hex.as_deref(), Some(item.as_str()));
    assert_eq!(held.preview_text.as_deref(), Some("Allow?"));
    let update = chat
        .receive(
            &item,
            MARMOT_APP_EVENT_KIND_AGENT_ITEM,
            agent_item_tags("approval", "running", 1),
            "Preparing",
            10,
        )
        .expect("the item's latest version is waiting for a person");
    assert_eq!(update.preview_text.as_deref(), Some("Allow?"));
    assert_eq!(update.delivery_key, held.delivery_key);
}

/// A member who sends an edit of the agent's item before the agent does owns
/// the row a late joiner sees until the item's first event arrives. The
/// agent's own alert at the same version, once that event arrives, is still
/// delivered: an item version's delivery names the row's author.
#[test]
fn an_edit_by_another_member_never_takes_the_agents_alert() {
    use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_AGENT_ITEM, MARMOT_APP_EVENT_KIND_EDIT};

    let mut chat = AgentNotifications::new();
    let agent = chat.agent.clone();
    let item = "b1".repeat(32);
    chat.agent = "cc".repeat(32);
    let forged = chat
        .receive(
            &"b2".repeat(32),
            MARMOT_APP_EVENT_KIND_EDIT,
            edit_of(&item, agent_item_tags("approval", "waiting", 2)),
            "Allow?",
            5,
        )
        .expect("the row is the other member's waiting approval");
    assert_eq!(forged.sender.account_id_hex, chat.agent);
    chat.agent = agent;
    assert!(
        chat.receive(
            &"b3".repeat(32),
            MARMOT_APP_EVENT_KIND_EDIT,
            edit_of(&item, agent_item_tags("approval", "waiting", 2)),
            "Allow?",
            11,
        )
        .is_none(),
        "the agent's edit is no version of another member's row"
    );
    let genuine = chat
        .receive(
            &item,
            MARMOT_APP_EVENT_KIND_AGENT_ITEM,
            agent_item_tags("approval", "running", 1),
            "Preparing",
            10,
        )
        .expect("the agent's item is waiting for a person");
    assert_eq!(genuine.sender.account_id_hex, chat.agent);
    assert_ne!(genuine.delivery_key, forged.delivery_key);
}

/// Event ids name no chat, and an edit can name any item id. An item shown
/// from an edit in one chat never replaces another chat's alert for that id.
#[test]
fn an_item_alert_in_one_chat_never_replaces_another_chats() {
    use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_AGENT_ITEM, MARMOT_APP_EVENT_KIND_EDIT};

    let mut chat = AgentNotifications::new();
    let item = "b1".repeat(32);
    let first = chat
        .receive(
            &item,
            MARMOT_APP_EVENT_KIND_AGENT_ITEM,
            agent_item_tags("approval", "waiting", 1),
            "Allow?",
            10,
        )
        .expect("the agent's item is waiting for a person");
    chat.move_to_chat(&"dd".repeat(32));
    let other = chat
        .receive(
            &"b2".repeat(32),
            MARMOT_APP_EVENT_KIND_EDIT,
            edit_of(&item, agent_item_tags("approval", "waiting", 1)),
            "Allow?",
            11,
        )
        .expect("the other chat's item is waiting for a person");
    assert_eq!(other.message_id_hex, first.message_id_hex);
    assert_ne!(other.notification_key, first.notification_key);
    assert_ne!(other.delivery_key, first.delivery_key);
}

#[test]
fn an_answer_a_control_or_a_remark_never_notifies_and_an_item_respects_mute() {
    use cgka_traits::app_event::{
        MARMOT_APP_EVENT_KIND_AGENT_ITEM, MARMOT_APP_EVENT_KIND_AGENT_REQUEST,
        MARMOT_APP_EVENT_KIND_CHAT,
    };

    let mut chat = AgentNotifications::new();
    let account = chat.account_id_hex.clone();
    assert!(
        chat.receive(
            &"c1".repeat(32),
            MARMOT_APP_EVENT_KIND_AGENT_REQUEST,
            vec![
                vec!["p".to_owned(), account.clone()],
                vec!["details".to_owned(), r#"{"action":"interrupt"}"#.to_owned()],
            ],
            "Stop",
            10,
        )
        .is_none()
    );
    let remark = vec![
        vec!["turn".to_owned(), "t-1".to_owned()],
        vec!["phase".to_owned(), "commentary".to_owned()],
    ];
    assert!(
        chat.receive(
            &"c2".repeat(32),
            MARMOT_APP_EVENT_KIND_CHAT,
            remark,
            "Running the tests now",
            11,
        )
        .is_none()
    );
    assert!(
        chat.receive(
            &"c3".repeat(32),
            MARMOT_APP_EVENT_KIND_CHAT,
            vec![vec!["turn".to_owned(), "t-1".to_owned()]],
            "All tests pass",
            12,
        )
        .is_some(),
        "the agent's answer alerts as any chat message does"
    );
    chat.app
        .set_chat_muted(chat.account_label, &chat.group_id_hex, None)
        .unwrap();
    assert!(
        chat.receive(
            &"c4".repeat(32),
            MARMOT_APP_EVENT_KIND_AGENT_ITEM,
            agent_item_tags("approval", "waiting", 1),
            "Allow?",
            13,
        )
        .is_none(),
        "a muted chat stays quiet"
    );
}

/// A message from any account signed in on this device is this device's own,
/// so hosts stay silent for every account that receives it (mdk#4866). One
/// long-lived resolver follows a sign-out and a sign-in.
#[test]
fn a_message_from_any_account_signed_in_here_is_from_self() {
    use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MARMOT_APP_EVENT_KIND_REACTION};

    let mut chat = AgentNotifications::new();
    let home = chat.app.account_home();
    let receiver = chat.account_id_hex.clone();
    let stranger = chat.agent.clone();
    let sibling = home.create_account("sibling").unwrap().account_id_hex;
    // Followed on this device without its key, so its messages come from
    // someone else.
    let tracked = nostr::prelude::Keys::generate().public_key().to_hex();
    home.add_public_account(&tracked).unwrap();

    let mut index = 0u8;
    let mut receive = |sender: &str, kind, tags, content: &str| {
        index += 1;
        chat.agent = sender.to_owned();
        let id = format!("{index:02x}").repeat(32);
        let update = chat
            .receive(&id, kind, tags, content, 10)
            .expect("every message here reaches the receiver");
        (id, update)
    };

    // The receiver's own message, sent from a linked device.
    let (own, update) = receive(&receiver, MARMOT_APP_EVENT_KIND_CHAT, vec![], "mine");
    assert!(update.is_from_self);

    let tag = |name: &str, value: &str| vec![vec![name.to_owned(), value.to_owned()]];
    for (name, kind, tags, content) in [
        ("message", MARMOT_APP_EVENT_KIND_CHAT, vec![], "hi"),
        ("reply", MARMOT_APP_EVENT_KIND_CHAT, tag("q", &own), "yes"),
        (
            "mention",
            MARMOT_APP_EVENT_KIND_CHAT,
            tag("p", &receiver),
            "you",
        ),
        (
            "reaction",
            MARMOT_APP_EVENT_KIND_REACTION,
            tag("e", &own),
            "👍",
        ),
        ("poll", MARMOT_APP_EVENT_KIND_POLL, vec![], "Lunch?"),
    ] {
        for (sender, from_self) in [(&sibling, true), (&stranger, false), (&tracked, false)] {
            let (_, update) = receive(sender, kind, tags.clone(), content);
            assert_eq!(update.is_from_self, from_self, "{name} from {sender}");
            assert_eq!(update.is_mention, name == "mention", "{name} from {sender}");
        }
    }

    for signed_out in [true, false] {
        home.set_account_signed_out("sibling", signed_out).unwrap();
        let (_, update) = receive(&sibling, MARMOT_APP_EVENT_KIND_CHAT, vec![], "hi");
        assert_eq!(update.is_from_self, !signed_out);
    }
}

/// An unmuted `DirectMentionsOnly` chat only notifies for direct mentions,
/// plus a `RemovedFromGroup` notice (mdk#4906); admin-change notices stay
/// dropped, and any mute silences everything. One long-lived resolver
/// follows changes to both the mode and mute (mdk#4318).
#[test]
fn direct_mentions_only_mode_filters_every_notification_but_a_direct_mention_or_removal() {
    use crate::ChatNotificationMode::{All, DirectMentionsOnly};
    use cgka_traits::app_event::{
        MARMOT_APP_EVENT_KIND_AGENT_ITEM, MARMOT_APP_EVENT_KIND_CHAT,
        MARMOT_APP_EVENT_KIND_REACTION,
    };

    let mut chat = AgentNotifications::new();
    let account = chat.account_id_hex.clone();
    let other = nostr::prelude::Keys::generate().public_key().to_hex();
    // A message this account sent, for reactions to target.
    let own = "d0".repeat(32);
    let peer = std::mem::replace(&mut chat.agent, account.clone());
    chat.receive(&own, MARMOT_APP_EVENT_KIND_CHAT, vec![], "mine", 1);
    chat.agent = peer.clone();
    let group_state = MarmotAppEvent::GroupEvent(crate::RuntimeGroupEvent {
        account_id_hex: account.clone(),
        account_label: chat.account_label.to_owned(),
        event: group_state_event(
            cgka_traits::GroupId::new(hex::decode(&chat.group_id_hex).unwrap()),
            Some(&peer),
            cgka_traits::engine::GroupStateChange::MemberRemoved {
                member: member_id_from_hex(&account),
            },
        ),
    });
    let mention = |who: &str| vec![vec!["p".to_owned(), who.to_owned()]];
    let mut index = 0u8;
    let mut receive = |chat: &mut AgentNotifications, kind, tags, content: &str| {
        index += 1;
        chat.receive(&format!("{index:02x}").repeat(32), kind, tags, content, 10)
    };
    let set_mode = |chat: &AgentNotifications, mode| {
        chat.app
            .set_chat_notification_mode(chat.account_label, &chat.group_id_hex, mode)
            .unwrap();
    };

    // Under `All` every kind notifies; this also warms the resolver cache.
    assert!(receive(&mut chat, MARMOT_APP_EVENT_KIND_CHAT, vec![], "plain").is_some());
    let reaction = vec![vec![EVENT_REF_TAG.to_owned(), own.clone()]];
    assert!(
        receive(
            &mut chat,
            MARMOT_APP_EVENT_KIND_REACTION,
            reaction.clone(),
            "👍"
        )
        .is_some()
    );
    let alert = agent_item_tags("approval", "waiting", 1);
    assert!(
        receive(
            &mut chat,
            MARMOT_APP_EVENT_KIND_AGENT_ITEM,
            alert.clone(),
            "Allow?"
        )
        .is_some()
    );
    assert!(
        notification_update_from_event_cached(&chat.app, &mut chat.resolver, &group_state)
            .unwrap()
            .is_some()
    );

    set_mode(&chat, DirectMentionsOnly);
    for (name, kind, tags, content) in [
        ("plain message", MARMOT_APP_EVENT_KIND_CHAT, vec![], "plain"),
        (
            "reaction",
            MARMOT_APP_EVENT_KIND_REACTION,
            reaction.clone(),
            "👍",
        ),
        (
            "agent alert",
            MARMOT_APP_EVENT_KIND_AGENT_ITEM,
            alert.clone(),
            "Allow?",
        ),
        (
            "another account's mention",
            MARMOT_APP_EVENT_KIND_CHAT,
            mention(&other),
            "hey",
        ),
    ] {
        assert!(receive(&mut chat, kind, tags, content).is_none(), "{name}");
    }
    // A removal notice is not a direct mention, but losing access must still
    // reach the user (mdk#4906); every other kind above stays dropped.
    let removed_update =
        notification_update_from_event_cached(&chat.app, &mut chat.resolver, &group_state)
            .unwrap()
            .expect("self-removal notifies under DirectMentionsOnly");
    assert!(matches!(
        removed_update.trigger,
        NotificationTrigger::RemovedFromGroup
    ));
    assert!(!removed_update.is_mention);
    // Admin-change notices are group-state too, but stay dropped here.
    for change in [
        cgka_traits::engine::GroupStateChange::AdminAdded {
            member: member_id_from_hex(&account),
        },
        cgka_traits::engine::GroupStateChange::AdminRemoved {
            member: member_id_from_hex(&account),
        },
    ] {
        let event = MarmotAppEvent::GroupEvent(crate::RuntimeGroupEvent {
            account_id_hex: account.clone(),
            account_label: chat.account_label.to_owned(),
            event: group_state_event(
                cgka_traits::GroupId::new(hex::decode(&chat.group_id_hex).unwrap()),
                Some(&peer),
                change,
            ),
        });
        assert_eq!(
            notification_update_from_event_cached(&chat.app, &mut chat.resolver, &event).unwrap(),
            None,
            "admin-change notices stay dropped under DirectMentionsOnly"
        );
    }
    let update = receive(
        &mut chat,
        MARMOT_APP_EVENT_KIND_CHAT,
        mention(&account),
        "hey",
    )
    .expect("a direct mention notifies");
    assert!(update.is_mention);

    set_mode(&chat, All);
    assert!(receive(&mut chat, MARMOT_APP_EVENT_KIND_CHAT, vec![], "plain").is_some());

    // Both modes stay quiet while muted.
    chat.app
        .set_chat_muted(chat.account_label, &chat.group_id_hex, None)
        .unwrap();
    assert!(receive(&mut chat, MARMOT_APP_EVENT_KIND_CHAT, vec![], "plain").is_none());
    assert!(
        receive(
            &mut chat,
            MARMOT_APP_EVENT_KIND_CHAT,
            mention(&account),
            "hey"
        )
        .is_none()
    );
    assert_eq!(
        notification_update_from_event_cached(&chat.app, &mut chat.resolver, &group_state).unwrap(),
        None
    );
    set_mode(&chat, DirectMentionsOnly);
    assert!(
        receive(
            &mut chat,
            MARMOT_APP_EVENT_KIND_CHAT,
            mention(&account),
            "hey"
        )
        .is_none()
    );
    // The removal exception must not override the mute.
    assert_eq!(
        notification_update_from_event_cached(&chat.app, &mut chat.resolver, &group_state).unwrap(),
        None
    );

    // Clearing the mute keeps the mode.
    chat.app
        .clear_chat_muted(chat.account_label, &chat.group_id_hex)
        .unwrap();
    assert!(receive(&mut chat, MARMOT_APP_EVENT_KIND_CHAT, vec![], "plain").is_none());
    assert!(
        receive(
            &mut chat,
            MARMOT_APP_EVENT_KIND_CHAT,
            mention(&account),
            "hey"
        )
        .is_some()
    );
}

/// A retained predecessor's event follows the mode and mute the setters write
/// to its `ReInit` head, not the predecessor's own stale rows, and a stitch
/// alone invalidates a resolver that cached the predecessor's settings.
#[test]
fn a_predecessor_event_follows_its_reinit_heads_mode_and_mute() {
    use crate::ChatNotificationMode::{All, DirectMentionsOnly};
    use cgka_traits::storage::GroupStorage;

    let dir = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
    let account = app
        .account_home()
        .create_account("alice")
        .unwrap()
        .account_id_hex;
    let sender = "bb".repeat(32);
    let mut resolver = NotificationResolver::default();
    let receive = |resolver: &mut NotificationResolver, group: &str, tags: Vec<Vec<String>>| {
        let mut message = received_chat("hi", tags);
        message.group_id = cgka_traits::GroupId::new(hex::decode(group).unwrap());
        let event = MarmotAppEvent::MessageReceived(RuntimeMessageReceived {
            account_id_hex: account.clone(),
            account_label: "alice".to_owned(),
            message,
        });
        notification_update_from_event_cached(&app, resolver, &event).unwrap()
    };
    let stitch = |old: &str, new: &str| {
        let storage = app.account_storage("alice").unwrap();
        storage
            .record_group_reinit_lineage(&cgka_traits::GroupReInitLineageEdge {
                predecessor_group_id: cgka_traits::GroupId::new(hex::decode(old).unwrap()),
                successor_group_id: cgka_traits::GroupId::new(hex::decode(new).unwrap()),
                old_group_epoch: cgka_traits::EpochId(4),
                new_ciphersuite: 0x0021,
                authenticated_at: cgka_traits::transport::Timestamp(20),
            })
            .unwrap();
        assert_eq!(
            storage
                .stitch_all_pending_reinit_continuity(
                    20,
                    &account,
                    &MarmotApp::chat_list_mention_classifier(&account),
                )
                .unwrap()
                .len(),
            1
        );
    };
    let mention = vec![vec!["p".to_owned(), account.clone()]];

    // Predecessor row `All`, head `DirectMentionsOnly`.
    let (old, new) = ("11".repeat(32), "22".repeat(32));
    for group in [&old, &new] {
        seed_group_state_resolver(&app, &mut resolver, "alice", group, Some(&sender), false);
    }
    app.set_chat_notification_mode("alice", &old, All).unwrap();
    app.set_chat_notification_mode("alice", &new, DirectMentionsOnly)
        .unwrap();
    assert!(
        receive(&mut resolver, &old, vec![]).is_some(),
        "warms the cache"
    );
    stitch(&old, &new);
    assert!(receive(&mut resolver, &old, vec![]).is_none());
    assert!(receive(&mut resolver, &old, mention.clone()).is_some());
    let settings = app.chat_notification_settings("alice", &old).unwrap();
    assert_eq!(
        (settings.group_id_hex.as_str(), settings.mode),
        (new.as_str(), DirectMentionsOnly)
    );

    // Predecessor row `DirectMentionsOnly`, head switched to `All`, then muted
    // and unmuted through the predecessor id.
    let (old, new) = ("33".repeat(32), "44".repeat(32));
    for group in [&old, &new] {
        seed_group_state_resolver(&app, &mut resolver, "alice", group, Some(&sender), false);
    }
    app.set_chat_notification_mode("alice", &old, DirectMentionsOnly)
        .unwrap();
    stitch(&old, &new);
    app.set_chat_notification_mode("alice", &new, All).unwrap();
    assert!(receive(&mut resolver, &old, vec![]).is_some());
    app.set_chat_muted("alice", &new, None).unwrap();
    assert!(receive(&mut resolver, &old, vec![]).is_none());
    assert!(receive(&mut resolver, &old, mention).is_none());
    app.clear_chat_muted("alice", &old).unwrap();
    assert!(receive(&mut resolver, &old, vec![]).is_some());
}

#[test]
fn push_platform_from_str_is_lowercase_only() {
    assert!(matches!(
        PushPlatform::from_str("apns"),
        Ok(PushPlatform::Apns)
    ));
    assert!(matches!(
        PushPlatform::from_str("fcm"),
        Ok(PushPlatform::Fcm)
    ));
    // Case variants MUST be rejected (lowercase-only per spec + no case-fold).
    for bad in ["Apns", "APNS", "Fcm", "FCM", "aPns", " apns", "apns "] {
        assert!(
            PushPlatform::from_str(bad).is_err(),
            "case/whitespace variant {bad:?} must be rejected"
        );
    }
}

// ---- Owner-authenticated token gossip (spec: "Owner authentication") ----

fn signed_token_record(
    keys: &Keys,
    group_id_hex: &str,
    leaf_index: u32,
    server_pubkey_hex: &str,
    owner_ts: i64,
) -> GroupPushTokenRecord {
    let group_id = hex::decode(group_id_hex).unwrap();
    let member_id_hex = keys.public_key().to_hex();
    let mut record = GroupPushTokenRecord {
        group_id_hex: group_id_hex.to_owned(),
        member_id_hex: member_id_hex.clone(),
        leaf_index,
        platform: PushPlatform::Apns,
        // Vary the fingerprint by stamp so distinct records get distinct digests.
        token_fingerprint: push_token_fingerprint(
            &group_id,
            &member_id_hex,
            PushPlatform::Apns,
            &owner_ts.to_be_bytes(),
        )
        .unwrap(),
        server_pubkey_hex: server_pubkey_hex.to_owned(),
        relay_hint: Some("wss://relay.example".to_owned()),
        encrypted_token: vec![0_u8; PUSH_ENCRYPTED_TOKEN_LEN],
        owner_ts,
        owner_sig: String::new(),
        updated_at_ms: owner_ts,
    };
    record.sign_owner(keys).unwrap();
    record
}

fn signed_removal_record(
    keys: &Keys,
    group_id_hex: &str,
    leaf_index: u32,
    server_pubkey_hex: &str,
    owner_ts: i64,
) -> PushTokenRemovalRecord {
    let group_id = hex::decode(group_id_hex).unwrap();
    let member_id_hex = keys.public_key().to_hex();
    let mut record = PushTokenRemovalRecord {
        member_id_hex: member_id_hex.clone(),
        leaf_index,
        platform: PushPlatform::Apns,
        token_fingerprint: push_token_fingerprint(
            &group_id,
            &member_id_hex,
            PushPlatform::Apns,
            &[1, 2, 3],
        )
        .unwrap(),
        server_pubkey_hex: server_pubkey_hex.to_owned(),
        owner_ts,
        owner_sig: String::new(),
    };
    record.sign_owner(group_id_hex, keys).unwrap();
    record
}

fn sign_token_record_with_event_kind(record: &mut GroupPushTokenRecord, keys: &Keys, kind: u16) {
    let proof_event = record.owner_proof().event(kind).unwrap();
    let signed = nostr::prelude::SignEvent::sign_event(keys, proof_event.clone()).unwrap();
    record.owner_sig = push_owner_sig_from_signed_event(&proof_event, signed).unwrap();
}

fn sign_removal_record_with_event_kind(
    record: &mut PushTokenRemovalRecord,
    group_id_hex: &str,
    keys: &Keys,
    kind: u16,
) {
    let proof_event = record.owner_proof(group_id_hex).event(kind).unwrap();
    let signed = nostr::prelude::SignEvent::sign_event(keys, proof_event.clone()).unwrap();
    record.owner_sig = push_owner_sig_from_signed_event(&proof_event, signed).unwrap();
}

fn sign_token_record_raw_legacy(record: &mut GroupPushTokenRecord, keys: &Keys) {
    let message = record.owner_proof().signing_digest().unwrap();
    let keypair = Keypair::from_secret_key(&Secp256k1::new(), keys.secret_key());
    record.owner_sig = hex::encode(
        Secp256k1::new()
            .sign_schnorr_no_aux_rand(&message, &keypair)
            .to_byte_array(),
    );
}

fn sign_removal_record_raw_legacy(
    record: &mut PushTokenRemovalRecord,
    group_id_hex: &str,
    keys: &Keys,
) {
    let message = record.owner_proof(group_id_hex).signing_digest().unwrap();
    let keypair = Keypair::from_secret_key(&Secp256k1::new(), keys.secret_key());
    record.owner_sig = hex::encode(
        Secp256k1::new()
            .sign_schnorr_no_aux_rand(&message, &keypair)
            .to_byte_array(),
    );
}

#[test]
fn current_and_legacy_profiles_enforce_the_owner_proof_matrix() {
    let keys = Keys::generate();
    let group = "ee".repeat(16);
    let server = "dd".repeat(32);
    let member = keys.public_key().to_hex();

    let current = signed_token_record(&keys, &group, 1, &server, 100);
    for profile in [ProtocolProfile::Current, ProtocolProfile::Legacy] {
        let verified = verify_push_gossip_for_profile(
            PushGossipAction::Upsert(vec![current.clone()]),
            &group,
            std::slice::from_ref(&member),
            profile,
        );
        assert!(
            matches!(verified, PushGossipAction::Upsert(records) if records.len() == 1),
            "kind-451 proof must be accepted for {profile:?}"
        );
    }

    let mut transitional = current.clone();
    sign_token_record_with_event_kind(&mut transitional, &keys, LEGACY_PUSH_OWNER_PROOF_EVENT_KIND);
    let current_result = verify_push_gossip_for_profile(
        PushGossipAction::Upsert(vec![transitional.clone()]),
        &group,
        std::slice::from_ref(&member),
        ProtocolProfile::Current,
    );
    assert!(matches!(current_result, PushGossipAction::Upsert(records) if records.is_empty()));
    let legacy_result = verify_push_gossip_for_profile(
        PushGossipAction::Upsert(vec![transitional]),
        &group,
        std::slice::from_ref(&member),
        ProtocolProfile::Legacy,
    );
    assert!(matches!(legacy_result, PushGossipAction::Upsert(records) if records.len() == 1));

    let mut wrong_registry_kind = current.clone();
    sign_token_record_with_event_kind(&mut wrong_registry_kind, &keys, 452);
    for profile in [ProtocolProfile::Current, ProtocolProfile::Legacy] {
        let result = verify_push_gossip_for_profile(
            PushGossipAction::Upsert(vec![wrong_registry_kind.clone()]),
            &group,
            std::slice::from_ref(&member),
            profile,
        );
        assert!(
            matches!(result, PushGossipAction::Upsert(records) if records.is_empty()),
            "kind-452 proof must be rejected for {profile:?}"
        );
    }

    let mut raw = current;
    sign_token_record_raw_legacy(&mut raw, &keys);
    let current_result = verify_push_gossip_for_profile(
        PushGossipAction::Upsert(vec![raw.clone()]),
        &group,
        std::slice::from_ref(&member),
        ProtocolProfile::Current,
    );
    assert!(matches!(current_result, PushGossipAction::Upsert(records) if records.is_empty()));
    let legacy_result = verify_push_gossip_for_profile(
        PushGossipAction::Upsert(vec![raw]),
        &group,
        std::slice::from_ref(&member),
        ProtocolProfile::Legacy,
    );
    assert!(matches!(legacy_result, PushGossipAction::Upsert(records) if records.len() == 1));
}

#[test]
fn removal_owner_proofs_follow_the_same_profile_matrix() {
    let keys = Keys::generate();
    let group = "ee".repeat(16);
    let server = "dd".repeat(32);
    let member = keys.public_key().to_hex();
    let current = signed_removal_record(&keys, &group, 1, &server, 100);

    let mut transitional = current.clone();
    sign_removal_record_with_event_kind(
        &mut transitional,
        &group,
        &keys,
        LEGACY_PUSH_OWNER_PROOF_EVENT_KIND,
    );
    let mut raw = current.clone();
    sign_removal_record_raw_legacy(&mut raw, &group, &keys);
    let mut wrong_kind = current.clone();
    sign_removal_record_with_event_kind(&mut wrong_kind, &group, &keys, 452);
    for (record, allowed) in [
        (current, [true, true]),
        (transitional, [false, true]),
        (raw, [false, true]),
        (wrong_kind, [false, false]),
    ] {
        for (profile, accept) in [ProtocolProfile::Current, ProtocolProfile::Legacy]
            .into_iter()
            .zip(allowed)
        {
            let verified = verify_push_gossip_for_profile(
                PushGossipAction::Remove(vec![record.clone()]),
                &group,
                std::slice::from_ref(&member),
                profile,
            );
            let PushGossipAction::Remove(records) = verified else {
                panic!("expected removal for {profile:?}")
            };
            if accept {
                assert_eq!(records, std::slice::from_ref(&record), "{profile:?}");
            } else {
                assert!(records.is_empty(), "{profile:?}");
            }
        }
    }
}

#[test]
fn removal_kind_451_vector_matches_the_adopted_spec() {
    let mut secret = [0_u8; 32];
    secret[31] = 3;
    let keys = Keys::new(nostr::prelude::SecretKey::from_slice(&secret).unwrap());
    let group_id_hex: String = (0_u8..32).map(|byte| format!("{byte:02x}")).collect();
    let record = PushTokenRemovalRecord {
        member_id_hex: keys.public_key().to_hex(),
        leaf_index: 3,
        platform: PushPlatform::Apns,
        token_fingerprint: "sha256:000102030405060708090a0b".to_owned(),
        server_pubkey_hex:
            "2f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4"
                .to_owned(),
        owner_ts: 1_700_000_000_000,
        owner_sig:
            "04c3588a6533399aeaebb6c596fab896186dd0af1f9724f2926d984d2876490c76e1d149127e0fa697d7f19a0807aa373e942f0eb33edc63071567f274ce3bec"
                .to_owned(),
    };

    let event = record
        .owner_proof(&group_id_hex)
        .event(PUSH_OWNER_PROOF_EVENT_KIND)
        .unwrap();
    assert_eq!(event.kind, Kind::Custom(PUSH_OWNER_PROOF_EVENT_KIND));
    assert_eq!(
        event.id.expect("owner-proof event id is computed").to_hex(),
        "be12f4d029d3cac4034251949d6c013ff18eae00870e199012c7a97e8960b7a2"
    );
    assert!(record.verify_owner_sig(&group_id_hex, ProtocolProfile::Current));
}

#[test]
fn future_or_negative_owner_timestamps_are_rejected_before_signature_work() {
    let keys = Keys::generate();
    let group = "ee".repeat(16);
    let server = "dd".repeat(32);
    let member = keys.public_key().to_hex();
    let too_future = unix_now_ms()
        .saturating_add(PUSH_OWNER_TS_MAX_FUTURE_MS)
        .saturating_add(60_000);
    let future = signed_token_record(&keys, &group, 1, &server, too_future);
    let negative = signed_token_record(&keys, &group, 2, &server, -1);
    let future_removal = signed_removal_record(&keys, &group, 1, &server, too_future);
    let negative_removal = signed_removal_record(&keys, &group, 2, &server, -1);

    reset_owner_signature_verification_count();
    let upserts = verify_push_gossip_for_profile(
        PushGossipAction::Upsert(vec![future, negative]),
        &group,
        std::slice::from_ref(&member),
        ProtocolProfile::Current,
    );
    let removals = verify_push_gossip_for_profile(
        PushGossipAction::Remove(vec![future_removal, negative_removal]),
        &group,
        std::slice::from_ref(&member),
        ProtocolProfile::Current,
    );
    assert!(matches!(upserts, PushGossipAction::Upsert(records) if records.is_empty()));
    assert!(matches!(removals, PushGossipAction::Remove(records) if records.is_empty()));
    assert_eq!(owner_signature_verification_count(), 0);
}

#[test]
fn verify_keeps_owner_signed_self_update() {
    let keys = Keys::generate();
    let group = "ee".repeat(32);
    let record = signed_token_record(&keys, &group, 1, &"dd".repeat(32), 100);
    let action = verify_push_gossip(
        PushGossipAction::Upsert(vec![record.clone()]),
        &group,
        &[keys.public_key().to_hex()],
    );
    assert_eq!(action, PushGossipAction::Upsert(vec![record]));
}

#[test]
fn verify_drops_forged_record_for_other_member() {
    // Attacker A signs a record, then relabels it as victim B. B's signature is
    // absent, so it is dropped even though B is a current member.
    let attacker = Keys::generate();
    let victim = Keys::generate();
    let group = "ee".repeat(32);
    let mut record = signed_token_record(&attacker, &group, 1, &"dd".repeat(32), 100);
    record.member_id_hex = victim.public_key().to_hex();
    let action = verify_push_gossip(
        PushGossipAction::Upsert(vec![record]),
        &group,
        &[victim.public_key().to_hex(), attacker.public_key().to_hex()],
    );
    assert_eq!(action, PushGossipAction::Upsert(vec![]));
}

#[test]
fn verify_drops_validly_signed_record_for_non_member() {
    let keys = Keys::generate();
    let group = "ee".repeat(32);
    let record = signed_token_record(&keys, &group, 1, &"dd".repeat(32), 100);
    let action = verify_push_gossip(
        PushGossipAction::Upsert(vec![record]),
        &group,
        &["bb".repeat(32)],
    );
    assert_eq!(action, PushGossipAction::Upsert(vec![]));
}

#[test]
fn verify_drops_record_signed_for_a_different_group() {
    // group_id is bound into the signature: a record signed for X must not verify
    // when relabeled and presented under Y.
    let keys = Keys::generate();
    let group_x = "11".repeat(32);
    let group_y = "22".repeat(32);
    let mut record = signed_token_record(&keys, &group_x, 1, &"dd".repeat(32), 100);
    record.group_id_hex = group_y.clone();
    let action = verify_push_gossip(
        PushGossipAction::Upsert(vec![record]),
        &group_y,
        &[keys.public_key().to_hex()],
    );
    assert_eq!(action, PushGossipAction::Upsert(vec![]));
}

#[test]
fn verify_drops_record_with_repointed_server() {
    // server_pubkey is bound into the signature: repointing it after signing
    // invalidates the record, so a relayer cannot redirect push routing.
    let keys = Keys::generate();
    let group = "ee".repeat(32);
    let mut record = signed_token_record(&keys, &group, 1, &"dd".repeat(32), 100);
    record.server_pubkey_hex = "cc".repeat(32);
    let action = verify_push_gossip(
        PushGossipAction::Upsert(vec![record]),
        &group,
        &[keys.public_key().to_hex()],
    );
    assert_eq!(action, PushGossipAction::Upsert(vec![]));
}

#[test]
fn verify_keeps_owner_signed_removal_and_drops_forged() {
    let owner = Keys::generate();
    let attacker = Keys::generate();
    let group = "ee".repeat(32);
    let good = signed_removal_record(&owner, &group, 1, &"dd".repeat(32), 100);
    let mut forged = signed_removal_record(&attacker, &group, 1, &"dd".repeat(32), 100);
    forged.member_id_hex = owner.public_key().to_hex();
    let action = verify_push_gossip(
        PushGossipAction::Remove(vec![good.clone(), forged]),
        &group,
        &[owner.public_key().to_hex(), attacker.public_key().to_hex()],
    );
    assert_eq!(action, PushGossipAction::Remove(vec![good]));
}

#[test]
fn recovery_skips_rows_before_the_subscription_watermark() {
    let mut record = AppMessageRecord {
        authority: None,
        message_id_hex: "11".repeat(32),
        direction: "received".to_owned(),
        group_id_hex: "22".repeat(16),
        sender: "33".repeat(32),
        plaintext: "old local observation".to_owned(),
        kind: 9,
        tags: Vec::new(),
        source_epoch: Some(1),
        retention: None,
        recorded_at: u64::MAX,
        received_at: 10,
        insert_order: 1,
        invalidated: false,
        moderation_grant: false,
    };

    assert!(
        !notification_recovery_is_fresh(&record, Some(11)),
        "a sender-controlled future timestamp must not revive stale history"
    );
    record.received_at = 11;
    assert!(notification_recovery_is_fresh(&record, Some(11)));
    record.received_at = 12;
    assert!(notification_recovery_is_fresh(&record, Some(11)));
    record.received_at = 1;
    assert!(notification_recovery_is_fresh(&record, None));
}

fn member_id_from_hex(value: &str) -> cgka_traits::MemberId {
    cgka_traits::MemberId::new(hex::decode(value).expect("member hex"))
}

fn group_state_event(
    group_id: cgka_traits::GroupId,
    actor: Option<&str>,
    change: cgka_traits::engine::GroupStateChange,
) -> cgka_traits::engine::GroupEvent {
    cgka_traits::engine::GroupEvent::GroupStateChanged {
        group_id,
        epoch: cgka_traits::EpochId(3),
        actor: actor.map(member_id_from_hex),
        change,
        origin_commit_id: Some(cgka_traits::MessageId::new(vec![0xAB; 32])),
    }
}

fn seed_group_state_resolver(
    app: &MarmotApp,
    resolver: &mut NotificationResolver,
    account_label: &str,
    group_id_hex: &str,
    actor_id_hex: Option<&str>,
    muted: bool,
) {
    let account = app.account_home().account(account_label).unwrap();
    let mut state = app.load_state(account_label).unwrap();
    state.groups.push(crate::AppGroupRecord::new(
        group_id_hex.to_owned(),
        crate::groups::AppGroupNostrRoutingComponent::new(cgka_traits::NostrRoutingV1 {
            nostr_group_id: [0xDD; 32],
            relays: vec!["wss://relay.example".into()],
        })
        .unwrap(),
        String::new(),
        String::new(),
        crate::AppGroupImageInput::default(),
        crate::groups::AppGroupAdminPolicyComponent::new(Vec::new()),
        crate::groups::AppGroupMessageRetentionComponent::disabled(),
    ));
    app.save_state(&state).unwrap();
    app.set_local_notifications_enabled(account_label, true)
        .unwrap();
    if muted {
        app.set_chat_muted(account_label, group_id_hex, None)
            .unwrap();
    }
    let mut users = vec![account.account_id_hex.as_str()];
    if let Some(actor_id_hex) = actor_id_hex {
        users.push(actor_id_hex);
    }
    for account_id in users {
        resolver.users.insert(
            account_id.to_owned(),
            NotificationUser {
                account_id_hex: account_id.to_owned(),
                display_name: None,
                picture_url: None,
            },
        );
    }
}

#[test]
fn group_state_classifier_notifies_only_local_self_affecting_changes() {
    let local = "aa".repeat(32);
    let actor = "bb".repeat(32);
    let other = "cc".repeat(32);

    assert!(matches!(
        classify_local_group_state_notification(
            &local,
            Some(&actor),
            cgka_traits::app_event::GROUP_SYSTEM_TYPE_MEMBER_REMOVED,
            Some(&local),
        ),
        Some(NotificationTrigger::RemovedFromGroup)
    ));
    assert!(matches!(
        classify_local_group_state_notification(
            &local,
            Some(&actor),
            cgka_traits::app_event::GROUP_SYSTEM_TYPE_ADMIN_ADDED,
            Some(&local),
        ),
        Some(NotificationTrigger::MadeAdmin)
    ));
    assert!(matches!(
        classify_local_group_state_notification(
            &local,
            Some(&actor),
            cgka_traits::app_event::GROUP_SYSTEM_TYPE_ADMIN_REMOVED,
            Some(&local),
        ),
        Some(NotificationTrigger::RemovedAsAdmin)
    ));

    assert_eq!(
        classify_local_group_state_notification(
            &local,
            Some(&actor),
            cgka_traits::app_event::GROUP_SYSTEM_TYPE_MEMBER_LEFT,
            Some(&local),
        ),
        None,
        "voluntary leave must not notify"
    );
    assert_eq!(
        classify_local_group_state_notification(
            &local,
            Some(&local),
            cgka_traits::app_event::GROUP_SYSTEM_TYPE_ADMIN_REMOVED,
            Some(&local),
        ),
        None,
        "self-demotion must not notify"
    );
    assert_eq!(
        classify_local_group_state_notification(
            &local,
            Some(&actor),
            cgka_traits::app_event::GROUP_SYSTEM_TYPE_MEMBER_REMOVED,
            Some(&other),
        ),
        None,
        "unrelated subjects must not notify"
    );
    assert!(matches!(
        classify_local_group_state_notification(
            &local,
            None,
            cgka_traits::app_event::GROUP_SYSTEM_TYPE_ADMIN_REMOVED,
            Some(&local),
        ),
        Some(NotificationTrigger::RemovedAsAdmin),
    ));
    assert_eq!(
        classify_local_group_state_notification(
            &local,
            Some(&actor),
            cgka_traits::app_event::GROUP_SYSTEM_TYPE_GROUP_RENAMED,
            None,
        ),
        None
    );
}

#[test]
fn group_state_live_classification_respects_settings_and_mute() {
    let dir = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
    let account_label = "alice";
    let local = app
        .account_home()
        .create_account(account_label)
        .unwrap()
        .account_id_hex;
    let actor = "bb".repeat(32);
    let group_id = cgka_traits::GroupId::new(vec![0xEE; 16]);
    let group_id_hex = hex::encode(group_id.as_slice());
    let event = MarmotAppEvent::GroupEvent(crate::RuntimeGroupEvent {
        account_id_hex: local.clone(),
        account_label: account_label.to_owned(),
        event: group_state_event(
            group_id.clone(),
            Some(&actor),
            cgka_traits::engine::GroupStateChange::MemberRemoved {
                member: member_id_from_hex(&local),
            },
        ),
    });

    let mut resolver = NotificationResolver::default();
    seed_group_state_resolver(
        &app,
        &mut resolver,
        account_label,
        &group_id_hex,
        Some(&actor),
        false,
    );
    let update = notification_update_from_event_cached(&app, &mut resolver, &event)
        .unwrap()
        .expect("unmuted eviction of the local account should notify");
    assert!(matches!(
        update.trigger,
        NotificationTrigger::RemovedFromGroup
    ));
    assert!(!update.is_mention);
    assert!(!update.is_from_self);
    assert!(update.notification_key.starts_with("group-state:"));

    app.set_chat_muted(account_label, &group_id_hex, None)
        .unwrap();
    assert_eq!(
        notification_update_from_event_cached(&app, &mut resolver, &event).unwrap(),
        None,
        "muted groups must suppress membership notifications"
    );

    app.clear_chat_muted(account_label, &group_id_hex).unwrap();
    app.set_local_notifications_enabled(account_label, false)
        .unwrap();
    assert!(
        matches!(
            notification_update_from_event_cached(&app, &mut resolver, &event),
            Err(crate::AppError::NotificationsDisabled)
        ),
        "disabled local notifications must suppress membership notifications"
    );
}

#[test]
fn group_state_live_and_recovery_share_a_deterministic_key() {
    let dir = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
    let account_label = "alice";
    let local = app
        .account_home()
        .create_account(account_label)
        .unwrap()
        .account_id_hex;
    let actor = "bb".repeat(32);
    let group_id = cgka_traits::GroupId::new(vec![0xEE; 16]);
    let group_id_hex = hex::encode(group_id.as_slice());
    let change = cgka_traits::engine::GroupStateChange::AdminAdded {
        member: member_id_from_hex(&local),
    };
    let actor_id = member_id_from_hex(&actor);
    let material =
        cgka_traits::app_event::group_system_event_material(&group_id, 3, Some(&actor_id), &change)
            .unwrap();

    let mut resolver = NotificationResolver::default();
    seed_group_state_resolver(
        &app,
        &mut resolver,
        account_label,
        &group_id_hex,
        Some(&actor),
        false,
    );
    let live = notification_update_from_event_cached(
        &app,
        &mut resolver,
        &MarmotAppEvent::GroupEvent(crate::RuntimeGroupEvent {
            account_id_hex: local.clone(),
            account_label: account_label.to_owned(),
            event: group_state_event(group_id, Some(&actor), change),
        }),
    )
    .unwrap()
    .expect("live admin grant should notify");

    let recovered = notification_update_from_group_system_record(
        &app,
        &mut resolver,
        account_label,
        &local,
        &AppMessageRecord {
            authority: None,
            message_id_hex: material.message_id_hex.clone(),
            direction: "system".to_owned(),
            group_id_hex,
            sender: actor.clone(),
            plaintext: material.content,
            kind: cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
            tags: material.tags,
            source_epoch: Some(3),
            retention: None,
            recorded_at: 30,
            received_at: 30,
            insert_order: 1,
            invalidated: false,
            moderation_grant: false,
        },
    )
    .unwrap()
    .expect("fresh kind-1210 recovery should notify");

    assert_eq!(live.notification_key, recovered.notification_key);
    assert!(matches!(live.trigger, NotificationTrigger::MadeAdmin));
    assert!(matches!(recovered.trigger, NotificationTrigger::MadeAdmin));
}

#[test]
fn recovery_skips_invalidated_group_system_rows() {
    let mut record = AppMessageRecord {
        authority: None,
        message_id_hex: "11".repeat(32),
        direction: "system".to_owned(),
        group_id_hex: "22".repeat(16),
        sender: "33".repeat(32),
        plaintext: "system".to_owned(),
        kind: cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
        tags: Vec::new(),
        source_epoch: Some(1),
        retention: None,
        recorded_at: 20,
        received_at: 20,
        insert_order: 1,
        invalidated: true,
        moderation_grant: false,
    };
    assert!(!notification_recovery_should_project(&record, Some(10)));
    record.invalidated = false;
    assert!(notification_recovery_should_project(&record, Some(10)));
    record.received_at = 9;
    assert!(!notification_recovery_should_project(&record, Some(10)));
}

#[test]
fn group_state_wake_targets_only_matching_non_self_effects() {
    let local = "aa".repeat(32);
    let bob = "bb".repeat(32);
    let carol = "cc".repeat(32);
    let group_id = cgka_traits::GroupId::new(vec![0xEE; 16]);
    let events = vec![
        group_state_event(
            group_id.clone(),
            Some(&local),
            cgka_traits::engine::GroupStateChange::MemberRemoved {
                member: member_id_from_hex(&bob),
            },
        ),
        group_state_event(
            group_id.clone(),
            Some(&local),
            cgka_traits::engine::GroupStateChange::MemberLeft {
                member: member_id_from_hex(&local),
            },
        ),
        group_state_event(
            group_id.clone(),
            Some(&local),
            cgka_traits::engine::GroupStateChange::AdminRemoved {
                member: member_id_from_hex(&local),
            },
        ),
        group_state_event(
            group_id,
            Some(&local),
            cgka_traits::engine::GroupStateChange::AdminAdded {
                member: member_id_from_hex(&carol),
            },
        ),
    ];
    let targets = wake_member_ids_from_group_events(&local, &events);
    assert!(targets.contains(&bob));
    assert!(targets.contains(&carol));
    assert!(!targets.contains(&local));
}

#[test]
fn group_state_wake_uses_only_snapshotted_target_tokens() {
    let bob = "bb".repeat(32);
    let carol = "cc".repeat(32);
    let group_id_hex = "ee".repeat(16);
    let tokens = vec![
        GroupPushTokenRecord {
            group_id_hex: group_id_hex.clone(),
            member_id_hex: bob.clone(),
            leaf_index: 1,
            platform: PushPlatform::Fcm,
            token_fingerprint: "fp-bob".to_owned(),
            server_pubkey_hex: "aa".repeat(32),
            relay_hint: Some("wss://hint.example".to_owned()),
            encrypted_token: vec![1; PUSH_ENCRYPTED_TOKEN_LEN],
            owner_ts: 0,
            owner_sig: String::new(),
            updated_at_ms: 0,
        },
        GroupPushTokenRecord {
            group_id_hex,
            member_id_hex: carol,
            leaf_index: 2,
            platform: PushPlatform::Fcm,
            token_fingerprint: "fp-carol".to_owned(),
            server_pubkey_hex: "aa".repeat(32),
            relay_hint: Some("wss://hint.example".to_owned()),
            encrypted_token: vec![2; PUSH_ENCRYPTED_TOKEN_LEN],
            owner_ts: 0,
            owner_sig: String::new(),
            updated_at_ms: 0,
        },
    ];
    let filtered = tokens_for_member_ids(tokens, [bob.as_str()]);
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].member_id_hex, bob);
}

#[test]
fn recover_notification_updates_rebuilds_fresh_kind_1210_rows() {
    let dir = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(dir.path());
    let account = home.create_account("alice").unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
    app.notification_settings("alice").unwrap();
    let local = account.account_id_hex.clone();
    let actor = "bb".repeat(32);
    let group_id = cgka_traits::GroupId::new(vec![0xEE; 16]);
    let change = cgka_traits::engine::GroupStateChange::MemberRemoved {
        member: member_id_from_hex(&local),
    };
    let actor_id = member_id_from_hex(&actor);
    let material =
        cgka_traits::app_event::group_system_event_material(&group_id, 4, Some(&actor_id), &change)
            .unwrap();
    app.record_account_app_event_at(
        "alice",
        &crate::AppMessageProjection {
            authority: None,
            message_id_hex: material.message_id_hex.clone(),
            source_message_id_hex: None,
            direction: "system".to_owned(),
            group_id_hex: material.group_id_hex,
            sender: actor,
            plaintext: material.content,
            kind: cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
            tags: material.tags,
            source_epoch: Some(4),
            retention: None,
            recorded_at: Some(40),
            origin_commit_id: Some("ab".repeat(32)),
            moderation_grant: false,
        },
        40,
    )
    .unwrap();

    let recovered = recover_notification_updates(&app, Some(40)).unwrap();
    assert_eq!(recovered.len(), 1);
    assert!(matches!(
        recovered[0].trigger,
        NotificationTrigger::RemovedFromGroup
    ));
    assert_eq!(
        recovered[0].notification_key,
        format!("group-state:{local}:{}", material.message_id_hex)
    );

    let stale = recover_notification_updates(&app, Some(41)).unwrap();
    assert!(
        stale.is_empty(),
        "pre-watermark kind-1210 rows must stay history"
    );
}

fn recovery_kind_1210_app(
    direction: &str,
    source_message_id_hex: Option<String>,
    direct_mentions_only: bool,
) -> (tempfile::TempDir, MarmotApp, String, String) {
    let dir = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(dir.path());
    let account = home.create_account("alice").unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
    app.notification_settings("alice").unwrap();
    let local = account.account_id_hex.clone();
    let actor = "bb".repeat(32);
    let group_id = cgka_traits::GroupId::new(vec![0xEE; 16]);
    let group_id_hex = hex::encode(group_id.as_slice());
    if direct_mentions_only {
        let mut state = app.load_state("alice").unwrap();
        state.groups.push(crate::AppGroupRecord::new(
            group_id_hex.clone(),
            crate::groups::AppGroupNostrRoutingComponent::new(cgka_traits::NostrRoutingV1 {
                nostr_group_id: [0xDD; 32],
                relays: vec!["wss://relay.example".into()],
            })
            .unwrap(),
            String::new(),
            String::new(),
            crate::AppGroupImageInput::default(),
            crate::groups::AppGroupAdminPolicyComponent::new(Vec::new()),
            crate::groups::AppGroupMessageRetentionComponent::disabled(),
        ));
        app.save_state(&state).unwrap();
        app.set_chat_notification_mode(
            "alice",
            &group_id_hex,
            crate::ChatNotificationMode::DirectMentionsOnly,
        )
        .unwrap();
    }
    let change = cgka_traits::engine::GroupStateChange::MemberRemoved {
        member: member_id_from_hex(&local),
    };
    let actor_id = member_id_from_hex(&actor);
    let material =
        cgka_traits::app_event::group_system_event_material(&group_id, 4, Some(&actor_id), &change)
            .unwrap();
    let message_id_hex = material.message_id_hex.clone();
    app.record_account_app_event_at(
        "alice",
        &crate::AppMessageProjection {
            authority: None,
            message_id_hex: material.message_id_hex.clone(),
            source_message_id_hex,
            direction: direction.to_owned(),
            group_id_hex: material.group_id_hex,
            sender: actor,
            plaintext: material.content,
            kind: cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
            tags: material.tags,
            source_epoch: Some(4),
            retention: None,
            recorded_at: Some(40),
            origin_commit_id: (direction == "system").then(|| "ab".repeat(32)),
            moderation_grant: false,
        },
        40,
    )
    .unwrap();
    (dir, app, local, message_id_hex)
}

/// A member-authored kind-1210 payload claiming this account was removed is
/// a claim, not proof: recovery must not turn a received row into a notice.
#[test]
fn recover_notification_updates_ignores_member_authored_kind_1210_rows() {
    let (_dir, app, _local, _message_id_hex) =
        recovery_kind_1210_app("received", Some("cd".repeat(32)), true);
    let recovered = recover_notification_updates(&app, Some(40)).unwrap();
    assert!(
        recovered.is_empty(),
        "received kind-1210 rows never become group-state notices"
    );
}

/// The projector-written system row still rebuilds the removal notice in a
/// `DirectMentionsOnly` chat, with `is_mention = false` (mdk#4906).
#[test]
fn recover_notification_updates_rebuilds_removal_in_direct_mentions_only_chat() {
    let (_dir, app, local, message_id_hex) = recovery_kind_1210_app("system", None, true);
    let recovered = recover_notification_updates(&app, Some(40)).unwrap();
    assert_eq!(recovered.len(), 1);
    assert!(matches!(
        recovered[0].trigger,
        NotificationTrigger::RemovedFromGroup
    ));
    assert!(!recovered[0].is_mention);
    assert_eq!(
        recovered[0].notification_key,
        format!("group-state:{local}:{message_id_hex}")
    );
}

#[test]
fn system_reaction_preview_decodes_only_supported_nonempty_text() {
    let reaction = received_reaction("👍", &"aa".repeat(32));
    for (content, expected) in [
        (
            r#"{"v":1,"system_type":"member_added","text":"Member added","data":{"actor":"private-id"}}"#,
            Some("Member added"),
        ),
        (
            r#"{"v":1,"system_type":"future_type","text":"Future activity"}"#,
            Some("Future activity"),
        ),
        (r#"{"v":1,"system_type":"member_added","text":"   "}"#, None),
        (
            r#"{"v":2,"system_type":"member_added","text":"future payload"}"#,
            None,
        ),
        (r#"{"v":1,"system_type":"member_added"}"#, None),
        ("not JSON", None),
    ] {
        let mut target = timeline_target(MARMOT_APP_EVENT_KIND_GROUP_SYSTEM, content);
        assert_eq!(
            reaction_notification_fields(&reaction, Some(&target)),
            (Some("👍".into()), expected.map(str::to_owned)),
            "{content}"
        );
        target.deleted = true;
        assert_eq!(
            reaction_notification_fields(&reaction, Some(&target)).1,
            None
        );
        target.deleted = false;
        target.invalidated = true;
        assert_eq!(
            reaction_notification_fields(&reaction, Some(&target)).1,
            None
        );
    }
    let oversized =
        serde_json::json!({"v":1,"system_type":"member_added","text":"x".repeat(16 * 1024)})
            .to_string();
    let target = timeline_target(MARMOT_APP_EVENT_KIND_GROUP_SYSTEM, &oversized);
    assert_eq!(
        reaction_notification_fields(&reaction, Some(&target)).1,
        None
    );
}

#[test]
fn system_reaction_notifications_use_stored_actor_and_respect_origin_withdrawal() {
    let dir = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
    let account = app.account_home().create_account("alice").unwrap();
    let local = account.account_id_hex;
    let peer = "bb".repeat(32);
    let group = cgka_traits::GroupId::new(vec![0xEE; 16]);
    let group_hex = hex::encode(group.as_slice());
    let mut resolver = NotificationResolver::default();
    seed_group_state_resolver(&app, &mut resolver, "alice", &group_hex, Some(&peer), false);
    for (index, actor) in [Some(local.as_str()), Some(peer.as_str()), None]
        .into_iter()
        .enumerate()
    {
        let material = group_system_event_material(
            &group,
            index as u64,
            actor.map(member_id_from_hex).as_ref(),
            &cgka_traits::engine::GroupStateChange::MemberAdded {
                member: member_id_from_hex(&peer),
            },
        )
        .unwrap();
        let origin = cgka_traits::MessageId::new(vec![index as u8 + 1; 32]);
        let projection = crate::AppMessageProjection {
            authority: None,
            message_id_hex: material.message_id_hex.clone(),
            source_message_id_hex: None,
            group_id_hex: group_hex.clone(),
            direction: "system".into(),
            sender: material.sender,
            plaintext: material.content,
            kind: MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
            tags: material.tags,
            source_epoch: Some(index as u64),
            retention: None,
            recorded_at: Some(10),
            origin_commit_id: Some(hex::encode(origin.as_slice())),
            moderation_grant: false,
        };
        app.record_account_app_event("alice", &projection).unwrap();
        let mut reaction = received_reaction("👍", &projection.message_id_hex);
        reaction.group_id = group.clone();
        let event = RuntimeMessageReceived {
            account_label: "alice".into(),
            account_id_hex: local.clone(),
            message: reaction,
        };
        let alert = notification_update_from_message(&app, &mut resolver, &event).unwrap();
        if actor != Some(local.as_str()) {
            assert!(
                alert.is_none(),
                "another actor or no actor must not notify this account"
            );
            continue;
        }
        assert_eq!(
            alert.unwrap().reacted_to_preview.as_deref(),
            Some("Member added")
        );
        let withdrawal = cgka_traits::engine::GroupEvent::GroupStateInvalidated {
            group_id: group.clone(),
            epoch: cgka_traits::EpochId(index as u64),
            invalidated_commit_id: origin,
            reason: cgka_traits::engine::GroupStateInvalidationReason::SupersededByBranchSelection,
        };
        app.projection_update_for_invalidation_event("alice", &withdrawal)
            .unwrap()
            .unwrap();
        // Replaying the source must not revive a losing commit or its preview.
        app.record_account_app_event("alice", &projection).unwrap();
        let alert = notification_update_from_message(&app, &mut resolver, &event).unwrap();
        assert!(alert.and_then(|alert| alert.reacted_to_preview).is_none());
    }
}

#[test]
fn a_reaction_to_an_agent_item_previews_it_only_while_it_is_readable() {
    use cgka_traits::app_event::{
        MARMOT_APP_EVENT_KIND_AGENT_ITEM, MARMOT_APP_EVENT_KIND_REACTION,
    };

    let mut chat = AgentNotifications::new();
    // Items this account's own agent sent, in the new shape and the old one.
    let reactor = std::mem::replace(&mut chat.agent, chat.account_id_hex.clone());
    let readable = "d1".repeat(32);
    let old = "d2".repeat(32);
    chat.receive(
        &readable,
        MARMOT_APP_EVENT_KIND_AGENT_ITEM,
        agent_item_tags("tool", "done", 1),
        "Ran `ls`",
        10,
    );
    chat.receive(
        &old,
        MARMOT_APP_EVENT_KIND_AGENT_ITEM,
        vec![vec!["status".to_owned(), "error".to_owned()]],
        r#"{"v":1,"status":"error","text":"failed","extra":{"path":"/home/me"}}"#,
        11,
    );
    chat.agent = reactor;
    let react = |chat: &mut AgentNotifications, id: &str, target: &str| {
        chat.receive(
            id,
            MARMOT_APP_EVENT_KIND_REACTION,
            vec![vec![EVENT_REF_TAG.to_owned(), target.to_owned()]],
            "👍",
            12,
        )
        .expect("a reaction to this account's message notifies")
        .reacted_to_preview
    };
    assert_eq!(
        react(&mut chat, &"d3".repeat(32), &readable).as_deref(),
        Some("Ran `ls`")
    );
    assert_eq!(react(&mut chat, &"d4".repeat(32), &old), None);
}

#[test]
fn lag_recovery_announces_an_agent_item_at_the_version_live_delivery_does() {
    use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_AGENT_ITEM, MARMOT_APP_EVENT_KIND_EDIT};

    let mut chat = AgentNotifications::new();
    let item = "e1".repeat(32);
    let first = chat
        .receive(
            &item,
            MARMOT_APP_EVENT_KIND_AGENT_ITEM,
            agent_item_tags("question", "waiting", 1),
            "Which branch?",
            10,
        )
        .expect("a waiting question alerts");
    let second = chat
        .receive(
            &"e2".repeat(32),
            MARMOT_APP_EVENT_KIND_EDIT,
            edit_of(&item, agent_item_tags("question", "waiting", 2)),
            "Which branch, main or dev?",
            11,
        )
        .expect("its next waiting version alerts");
    assert_eq!(second.notification_key, first.notification_key);
    assert_ne!(second.delivery_key, first.delivery_key);

    // After a lag, recovery rebuilds the item once, at the version a live
    // subscriber would have delivered last: new after the first version, a
    // repeat after the second.
    let recovered = recover_notification_updates(&chat.app, None)
        .unwrap()
        .into_iter()
        .filter(|update| update.notification_key == first.notification_key)
        .collect::<Vec<_>>();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].delivery_key, second.delivery_key);
    assert_eq!(
        recovered[0].preview_text.as_deref(),
        Some("Which branch, main or dev?")
    );
}

const PUSH_V2_VECTOR_ZERO_KEM_PK_HEX: &str = concat!(
    "7788969e13549e3a4d03bcc0a3010600f6b36b7041023506dc359c95640cae33",
    "0cc3d9b94b374402fc87cc71259800c6ce3244f1d104d22cc187042755998c74",
    "a0bc66895fc6483e64934834618bb09354b85c54a9603fb49a9e8be67c30565c",
    "96983cbee870c08c27a6890d2d3a9243b59f7339a4e6c03045828045e730bd52",
    "a72558112bd8258ea772f0917f62b753c634bb5c4245cf26259cb44ef42abc66",
    "b28f52ecce249a5a95907f3696b86b38b663044492d75575a41947c5348db832",
    "86c687cf55289e8c59bc503e319b0a7ce1be7eb4bde1224a54907db090c918e9",
    "0bbcca81ed660d9a760588605bee2b631a27c5a1c8b8baf17088864d6bf4b02b",
    "3c03f99999426cb2d7a57c49c0132d16a89c0b49c9e33ec50a1d65db5a5c5c90",
    "86031be245b5e44a06dbdabb0f651a91ba57605a73ef8c4414d0048693b6cc07",
    "8e935c6e5975abf71a34c5841706cb23835821950a2d2560628e043b4c01adb5",
    "53abe6a7382428bc40a5af159a12829811df0243450980b5894e142451566c99",
    "f22b6b5b21423214597f3a8666ca367a21632a822b4bc34ad3d1acbd994d105a",
    "0b9d8ace2633cab8036f07f52062e00563e65e3d4c8daf38178947a3ddf4bc7f",
    "b8c3578c915036c4993532da49ce08c323b93184e4c8a0b6949b3d27a6274557",
    "8d87a565e6909a624c678ab413d378975b21e29411bbb7c0fe6aba7ef74a7116",
    "41012044e301851c4a5a7ecc15d1a08730a439461792708403d8b6b563f14fcc",
    "9cb937b642335029617b3236708aba3224c5496fb8dc9a214a90c267c96926c7",
    "0d6c834cd5825f078d212c16584bc16754bad6e81aae80abe5540807e1618734",
    "6e649acf349126ff4a9ae1843a973280bc1ca442a4285709bc1ae95171c50e96",
    "40388a6828963b64b1a5664d006721cc16e1d0302aa99c43e469f2158fcb90b0",
    "8d6536f9f79c84e07502d93f1d237af605a85f65c15fb464c1596561c451b438",
    "4493c156db763b372732af8042e828a735f0ae0bab53608469de9ccf95c68b22",
    "2802ed0b9e84a96816516bd05b456d7296aae630d1582ae29b1153415d9c301c",
    "f7e49c880bac97db273bca108c850e6007b31c47c029499285f80cdcc57c8deb",
    "15484411fd57a013a4742bc6446458c293a515c7034833c6b23ff0be08a72c0e",
    "e7ba71603131f0a6df6b95caf7692037bb1e62b7cbe1a902cb9860b6b4d7c406",
    "ee2a9112d4423d9aa685f411c3a9a2957a1dc1ec35344cb124c703974563f82c",
    "b2cd32a9c064aae41ba413a3c841903d0d7206d84b8dc6804084f59f96631dc7",
    "2a84d0940b105c0657c5b499e1913898941bb553c3f1b54b162c98eb5d56051b",
    "20e5810b03268dc1bb1014cf5542af4bcb394a78a9ab9969c62cc0373836e5c7",
    "84e0746782423d8268ad2ae4b51ebc982fb2959b285acd6c1af71a745ac268ac",
    "01cf502c7f837329023c233ea640b393c9dce47a50bba39c320384db3ac84b36",
    "d9e3ac968c6435bbb3f3b61a364044f8ca67d0c20dc6810881f3bed61542309a",
    "114cf26e8eec3a69e59c1eb4bfaecabfdc5780a730a8a6c63d9739480a944c3e",
    "42bb73e713a25282c4f4447b41c4dac3b139faba978395b9347c8ec01ebb51b2",
    "08c445d52d8a8ce0ebaf6a826afb19e0995c1ff46fcfdff93434ad9bcd6eb435",
    "5757ecb5c26d56d2bf1df7efdda55999541708b6b1677a9cb0028566e7ba376d",
);

fn derive_test_xwing_keypair(seed_byte: u8) -> (Vec<u8>, Vec<u8>) {
    let hpke = Hpke::<HpkeRustCrypto>::try_new(
        Mode::Base,
        KemAlgorithm::XWingDraft06,
        KdfAlgorithm::HkdfSha384,
        AeadAlgorithm::ChaCha20Poly1305,
    )
    .unwrap();
    let ikm = [seed_byte; 32];
    let (sk, pk) = hpke.derive_key_pair(&ikm).unwrap().into_keys();
    (sk.as_slice().to_vec(), pk.as_slice().to_vec())
}

#[test]
fn push_v2_derivation_vector_matches_spec() {
    let server_kem_pk = hex::decode(PUSH_V2_VECTOR_ZERO_KEM_PK_HEX).unwrap();
    assert_eq!(server_kem_pk.len(), PUSH_V2_SERVER_KEM_PK_LEN);
    assert_eq!(
        hex::encode(Sha256::digest(&server_kem_pk)),
        "ee20511931146eba686eda55417051ab6b4fc46ba9cdb64e76d85059065fcb67"
    );

    let server_pubkey: [u8; 32] =
        hex::decode("2f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4")
            .unwrap()
            .try_into()
            .unwrap();
    let key_id = push_v2_server_key_id(&server_kem_pk).unwrap();
    assert_eq!(hex::encode(key_id), "619b2acaaac3e4d4");

    let info = push_v2_hpke_info(&server_pubkey, &key_id);
    assert_eq!(info.len(), PUSH_V2_HPKE_INFO_LEN);
    assert_eq!(
        hex::encode(info),
        "6d61726d6f742d707573682d746f6b656e2d7632647a2f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4619b2acaaac3e4d4"
    );
}

#[test]
fn push_v2_encrypted_token_round_trip_and_fail_closed_matrix() {
    let server_secret_key = server_secret();
    let server_pk_hex = server_pubkey_hex(&server_secret_key);
    let (sk, pk) = derive_test_xwing_keypair(0x21);
    let (_, other_pk) = derive_test_xwing_keypair(0x22);

    // Round-trip both platforms at min (1B) and max (1021B) lengths.
    for (platform, raw_token) in [
        (PushPlatform::Apns, vec![0xaa_u8; 1]),
        (PushPlatform::Apns, vec![0xbb_u8; 32]),
        (PushPlatform::Fcm, vec![b'f'; PUSH_MAX_PROVIDER_TOKEN_LEN]),
    ] {
        let blob1 = encrypted_push_token_v2(platform, &raw_token, &server_pk_hex, &pk).unwrap();
        let blob2 = encrypted_push_token_v2(platform, &raw_token, &server_pk_hex, &pk).unwrap();
        assert_eq!(blob1.len(), PUSH_ENCRYPTED_TOKEN_V2_LEN);
        assert_ne!(blob1, blob2, "fresh HPKE randomness must randomize blobs");

        let b64 = BASE64_STANDARD.encode(&blob1);
        assert_eq!(b64.len(), PUSH_ENCRYPTED_TOKEN_V2_B64_LEN);
        assert!(b64.ends_with("=="));

        let (kem_id, key_id) = parse_encrypted_token_v2_header(&blob1).unwrap();
        assert_eq!(kem_id, PUSH_V2_KEM_ID);
        assert_eq!(key_id, push_v2_server_key_id(&pk).unwrap());

        let (dec_platform, dec_token) =
            decrypt_push_token_v2(&blob1, &server_pk_hex, &sk, &pk).unwrap();
        assert_eq!(dec_platform, platform);
        assert_eq!(dec_token, raw_token);
    }

    // Encrypt-side rejections.
    assert!(encrypted_push_token_v2(PushPlatform::Apns, &[], &server_pk_hex, &pk).is_err());
    assert!(
        encrypted_push_token_v2(
            PushPlatform::Fcm,
            &vec![b'x'; PUSH_MAX_PROVIDER_TOKEN_LEN + 1],
            &server_pk_hex,
            &pk,
        )
        .is_err()
    );
    assert!(
        encrypted_push_token_v2(
            PushPlatform::Apns,
            b"tok",
            &server_pk_hex.to_ascii_uppercase(),
            &pk,
        )
        .is_err()
    );
    assert!(
        encrypted_push_token_v2(PushPlatform::Apns, b"tok", &server_pk_hex, &pk[..1215]).is_err()
    );

    // Decrypt-side fail-closed matrix.
    let valid_blob =
        encrypted_push_token_v2(PushPlatform::Apns, b"device-tok", &server_pk_hex, &pk).unwrap();
    assert!(decrypt_push_token_v2(&valid_blob[..2169], &server_pk_hex, &sk, &pk).is_err());
    let mut extended = valid_blob.clone();
    extended.push(0);
    assert!(decrypt_push_token_v2(&extended, &server_pk_hex, &sk, &pk).is_err());

    let mut wrong_kem = valid_blob.clone();
    wrong_kem[0..2].copy_from_slice(&0x0001_u16.to_be_bytes());
    assert!(decrypt_push_token_v2(&wrong_kem, &server_pk_hex, &sk, &pk).is_err());

    let mut wrong_key_id = valid_blob.clone();
    wrong_key_id[2] ^= 0xff;
    assert!(decrypt_push_token_v2(&wrong_key_id, &server_pk_hex, &sk, &pk).is_err());
    assert!(decrypt_push_token_v2(&valid_blob, &server_pk_hex, &sk, &other_pk).is_err());

    let other_server = "11".repeat(32);
    assert!(decrypt_push_token_v2(&valid_blob, &other_server, &sk, &pk).is_err());
    assert!(matches!(
        decrypt_push_token_v2(&valid_blob, &server_pk_hex, &[], &pk),
        Err(AppError::InvalidPushServer(_))
    ));
    assert!(matches!(
        decrypt_push_token_v2(&valid_blob, &server_pk_hex, &[0_u8; 5], &pk),
        Err(AppError::InvalidPushServer(_))
    ));

    let mut tampered_enc = valid_blob.clone();
    tampered_enc[15] ^= 0x01;
    assert!(decrypt_push_token_v2(&tampered_enc, &server_pk_hex, &sk, &pk).is_err());

    let mut tampered_tag = valid_blob.clone();
    let last = tampered_tag.len() - 1;
    tampered_tag[last] ^= 0x80;
    assert!(decrypt_push_token_v2(&tampered_tag, &server_pk_hex, &sk, &pk).is_err());

    // Forge ciphertext with invalid platform byte and over-long token_length (1022) encrypted under the real HPKE suite:
    // decrypt must fail cleanly without out-of-bounds panic.
    let key_id = push_v2_server_key_id(&pk).unwrap();
    let server_pubkey_bytes: [u8; 32] = hex::decode(&server_pk_hex).unwrap().try_into().unwrap();
    let info = push_v2_hpke_info(&server_pubkey_bytes, &key_id);
    for (bad_platform, bad_len) in [(0x03_u8, 10_u16), (0x01_u8, 0_u16), (0x01_u8, 1022_u16)] {
        let mut bad_pt = [0_u8; PUSH_TOKEN_PLAINTEXT_LEN];
        bad_pt[0] = bad_platform;
        bad_pt[1..3].copy_from_slice(&bad_len.to_be_bytes());
        let mut hpke = Hpke::<HpkeRustCrypto>::try_new(
            Mode::Base,
            KemAlgorithm::XWingDraft06,
            KdfAlgorithm::HkdfSha384,
            AeadAlgorithm::ChaCha20Poly1305,
        )
        .unwrap();
        let (enc, ct) = hpke
            .seal(
                &HpkeRsPublicKey::new(pk.clone()),
                &info,
                &[],
                &bad_pt,
                None,
                None,
                None,
            )
            .unwrap();
        let mut crafted = Vec::with_capacity(PUSH_ENCRYPTED_TOKEN_V2_LEN);
        crafted.extend_from_slice(&PUSH_V2_KEM_ID.to_be_bytes());
        crafted.extend_from_slice(&key_id);
        crafted.extend_from_slice(enc.as_slice());
        crafted.extend_from_slice(ct.as_slice());
        assert!(decrypt_push_token_v2(&crafted, &server_pk_hex, &sk, &pk).is_err());
    }
}

fn valid_v2_encrypted_token_b64() -> String {
    let mut raw = vec![0x11_u8; PUSH_ENCRYPTED_TOKEN_V2_LEN];
    raw[0..2].copy_from_slice(&PUSH_V2_KEM_ID.to_be_bytes());
    BASE64_STANDARD.encode(raw)
}

fn valid_push_v2_entry_json() -> serde_json::Value {
    // Intentionally NOT a valid secp256k1 x-only point.
    serde_json::json!({
        "member_id_hex": "ff".repeat(32),
        "leaf_index": 3,
        "leaf_instance_id_hex": "aa".repeat(32),
        "platform": "apns",
        "token_fingerprint": "sha256:0123456789abcdef01234567",
        "server_pubkey_hex": "2f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4",
        "relay_hint": "  wss://relay.example  ",
        "encrypted_token": valid_v2_encrypted_token_b64(),
        "owner_ts": 1_735_680_000_000_u64,
        "owner_sig": BASE64_STANDARD.encode([0x5a_u8; 64]),
        "unknown_future_field": true,
    })
}

fn valid_push_v2_removal_json() -> serde_json::Value {
    let mut v = valid_push_v2_entry_json();
    let obj = v.as_object_mut().unwrap();
    obj.remove("relay_hint");
    obj.remove("encrypted_token");
    v
}

#[test]
fn push_v2_gossip_kinds_447_448_449_strict_validation_and_non_secp256k1_member_id() {
    // Confirm the member_id fixture is rejected by secp256k1 x-only parsing yet accepted by push v2.
    let non_secp = [0xff_u8; 32];
    assert!(XOnlyPublicKey::from_slice(&non_secp).is_err());

    let group_id_hex = "00112233445566778899aabbccddeeff";
    let add_json = serde_json::json!({
        "v": PUSH_VERSION_V2,
        "tokens": [valid_push_v2_entry_json()],
        "extra_root": "ignored",
    })
    .to_string();
    let PushGossipActionV2::Upsert(records) = parse_push_gossip_v2(
        MARMOT_APP_EVENT_KIND_PUSH_TOKEN_UPDATE,
        group_id_hex,
        &add_json,
    )
    .unwrap() else {
        panic!("expected Upsert");
    };
    assert_eq!(records.len(), 1);
    let rec = &records[0];
    assert_eq!(rec.member_id_hex, "ff".repeat(32));
    // Non-whitespace relay_hint keeps exact leading/trailing spaces without trimming.
    assert_eq!(rec.relay_hint.as_deref(), Some("  wss://relay.example  "));
    assert_eq!(rec.encrypted_token.len(), PUSH_ENCRYPTED_TOKEN_V2_LEN);
    assert_eq!(rec.owner_sig, vec![0x5a_u8; 64]);

    // Kind 448 round-trip and record_digest_v2 alignment with cgka_traits.
    let list_json = serde_json::to_string(&PushTokenGossipPayloadV2 {
        v: PUSH_VERSION_V2.to_owned(),
        tokens: vec![rec.to_entry()],
    })
    .unwrap();
    let PushGossipActionV2::Upsert(list_records) = parse_push_gossip_v2(
        MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST,
        group_id_hex,
        &list_json,
    )
    .unwrap() else {
        panic!("expected Upsert from kind 448");
    };
    assert_eq!(list_records, records);

    // Kind 449 removal round-trip.
    let rem_json = serde_json::json!({
        "v": PUSH_VERSION_V2,
        "removals": [valid_push_v2_removal_json()],
    })
    .to_string();
    let PushGossipActionV2::Remove(removals) = parse_push_gossip_v2(
        MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL,
        group_id_hex,
        &rem_json,
    )
    .unwrap() else {
        panic!("expected Remove");
    };
    assert_eq!(removals.len(), 1);
    assert_eq!(removals[0].member_id_hex, "ff".repeat(32));

    // Missing tokens/removals read as empty.
    assert_eq!(
        parse_push_gossip_v2(
            MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST,
            group_id_hex,
            r#"{"v":"marmot-push-v2"}"#,
        )
        .unwrap(),
        PushGossipActionV2::Upsert(vec![])
    );
    assert_eq!(
        parse_push_gossip_v2(
            MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL,
            group_id_hex,
            r#"{"v":"marmot-push-v2"}"#,
        )
        .unwrap(),
        PushGossipActionV2::Remove(vec![])
    );

    // Wrong version and non-array / > 32 array rejected pre-parse.
    assert!(
        parse_push_gossip_v2(
            MARMOT_APP_EVENT_KIND_PUSH_TOKEN_UPDATE,
            group_id_hex,
            &serde_json::json!({"v": PUSH_VERSION, "tokens": []}).to_string(),
        )
        .is_err()
    );
    assert!(
        parse_push_gossip_v2(
            MARMOT_APP_EVENT_KIND_PUSH_TOKEN_UPDATE,
            group_id_hex,
            r#"{"v":"marmot-push-v2","tokens":"not-an-array"}"#,
        )
        .is_err()
    );
    let oversized_tokens = serde_json::json!({
        "v": PUSH_VERSION_V2,
        "tokens": vec![valid_push_v2_entry_json(); PUSH_MAX_GOSSIP_ENTRIES + 1],
    })
    .to_string();
    assert!(
        parse_push_gossip_v2(
            MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST,
            group_id_hex,
            &oversized_tokens
        )
        .is_err()
    );

    // Whitespace-only relay_hint becomes None and deduplicates against omitted relay_hint.
    let mut no_hint = valid_push_v2_entry_json();
    no_hint.as_object_mut().unwrap().remove("relay_hint");
    let mut ws_hint = valid_push_v2_entry_json();
    ws_hint["relay_hint"] = serde_json::json!(" \t\n ");
    let dedup_json = serde_json::json!({
        "v": PUSH_VERSION_V2,
        "tokens": [no_hint, ws_hint],
    })
    .to_string();
    let PushGossipActionV2::Upsert(deduped) = parse_push_gossip_v2(
        MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST,
        group_id_hex,
        &dedup_json,
    )
    .unwrap() else {
        panic!("expected Upsert");
    };
    assert_eq!(deduped.len(), 1);
    assert_eq!(deduped[0].relay_hint, None);

    // Every malformed field drops ONLY the offending entry without poisoning valid siblings.
    let bad_tokens: Vec<serde_json::Value> = vec![
        {
            let mut e = valid_push_v2_entry_json();
            e["member_id_hex"] = serde_json::json!("FF".repeat(32));
            e
        },
        {
            let mut e = valid_push_v2_entry_json();
            e["leaf_instance_id_hex"] = serde_json::json!("00".repeat(32));
            e
        },
        {
            let mut e = valid_push_v2_entry_json();
            e["leaf_instance_id_hex"] = serde_json::json!("AA".repeat(32));
            e
        },
        {
            let mut e = valid_push_v2_entry_json();
            e["platform"] = serde_json::json!("APNS");
            e
        },
        {
            let mut e = valid_push_v2_entry_json();
            e["token_fingerprint"] = serde_json::json!("sha256:0123456789ABCDEF01234567");
            e
        },
        {
            let mut e = valid_push_v2_entry_json();
            e["server_pubkey_hex"] = serde_json::json!("AA".repeat(31));
            e
        },
        {
            let mut e = valid_push_v2_entry_json();
            e["relay_hint"] = serde_json::json!("a".repeat(PUSH_RECORD_V2_MAX_RELAY_HINT_LEN + 1));
            e
        },
        {
            let mut e = valid_push_v2_entry_json();
            e["relay_hint"] = serde_json::json!(" ".repeat(PUSH_RECORD_V2_MAX_RELAY_HINT_LEN + 1));
            e
        },
        {
            let mut e = valid_push_v2_entry_json();
            // Wrong length (v1 1084 bytes)
            e["encrypted_token"] = serde_json::json!(BASE64_STANDARD.encode([0x64_u8; 1084]));
            e
        },
        {
            let mut e = valid_push_v2_entry_json();
            // 2170 bytes with wrong kem_id (0x0001 != 0x647a)
            let mut bad_kem = vec![0_u8; PUSH_ENCRYPTED_TOKEN_V2_LEN];
            bad_kem[0..2].copy_from_slice(&0x0001_u16.to_be_bytes());
            e["encrypted_token"] = serde_json::json!(BASE64_STANDARD.encode(bad_kem));
            e
        },
        {
            let mut e = valid_push_v2_entry_json();
            // Unpadded base64 even with extra chars stripped
            e["encrypted_token"] =
                serde_json::json!(valid_v2_encrypted_token_b64().trim_end_matches('='));
            e
        },
        {
            let mut e = valid_push_v2_entry_json();
            e["owner_ts"] = serde_json::json!(-1);
            e
        },
        {
            let mut e = valid_push_v2_entry_json();
            e["owner_ts"] = serde_json::json!(PUSH_RECORD_V2_MAX_OWNER_TS + 1);
            e
        },
        {
            let mut e = valid_push_v2_entry_json();
            e["owner_sig"] = serde_json::json!("");
            e
        },
        {
            let mut e = valid_push_v2_entry_json();
            e["owner_sig"] =
                serde_json::json!(BASE64_STANDARD.encode([0x5a_u8; 64]).trim_end_matches('='));
            e
        },
        {
            let mut e = valid_push_v2_entry_json();
            e["owner_sig"] =
                serde_json::json!(
                    BASE64_STANDARD.encode(vec![0x11_u8; PUSH_RECORD_V2_MAX_SIG_LEN + 1])
                );
            e
        },
    ];
    for (index, bad) in bad_tokens.iter().enumerate() {
        let content = format!(r#"{{"v":"{PUSH_VERSION_V2}","tokens":[{bad}]}}"#);
        assert_eq!(
            parse_push_gossip_v2(
                MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST,
                group_id_hex,
                &content
            )
            .unwrap(),
            PushGossipActionV2::Upsert(vec![]),
            "malformed token {index} survived alone"
        );
    }
    let mut mixed = vec![valid_push_v2_entry_json()];
    mixed.extend(bad_tokens);
    let mixed_json = serde_json::json!({
        "v": PUSH_VERSION_V2,
        "tokens": mixed,
    })
    .to_string();
    let PushGossipActionV2::Upsert(survived) = parse_push_gossip_v2(
        MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST,
        group_id_hex,
        &mixed_json,
    )
    .unwrap() else {
        panic!("expected Upsert");
    };
    assert_eq!(survived, records);

    // Reject positional array envelopes, positional array entries, and 130-level deep bad entries
    // while keeping valid object siblings intact.
    assert!(
        parse_push_gossip_v2(
            MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST,
            group_id_hex,
            r#"["marmot-push-v2",[]]"#,
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<PushTokenGossipEntryV2>(
            r#"["a",0,"b","apns","sha256:00","c","tok",1,"sig"]"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<PushTokenRemovalEntryV2>(
            r#"["a",0,"b","apns","sha256:00","c",1,"sig"]"#
        )
        .is_err()
    );

    let deep_array = format!("{}0{}", "[".repeat(140), "]".repeat(140));
    let deep_obj = format!("{}0{}", "{\"k\":".repeat(140), "}".repeat(140));
    let valid_tok_str = valid_push_v2_entry_json().to_string();
    let valid_rem_str = valid_push_v2_removal_json().to_string();
    let pos_tok_arr = serde_json::json!([
        "ff".repeat(32),
        3,
        "aa".repeat(32),
        "apns",
        "sha256:0123456789abcdef01234567",
        "2f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4",
        valid_v2_encrypted_token_b64(),
        1_735_680_000_000_u64,
        BASE64_STANDARD.encode([0x5a_u8; 64]),
    ])
    .to_string();
    let pos_rem_arr = serde_json::json!([
        "ff".repeat(32),
        3,
        "aa".repeat(32),
        "apns",
        "sha256:0123456789abcdef01234567",
        "2f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4",
        1_735_680_000_000_u64,
        BASE64_STANDARD.encode([0x5a_u8; 64]),
    ])
    .to_string();
    let mut stripped_entry = valid_push_v2_entry_json();
    stripped_entry
        .as_object_mut()
        .unwrap()
        .remove("member_id_hex");
    let stripped_body = stripped_entry.to_string();
    let deep_bad_entry_obj = format!("{{\"member_id_hex\":{deep_array},{}", &stripped_body[1..]);
    let deep_unknown_valid_entry = format!("{{\"extra_nested\":{deep_obj},{}", &valid_tok_str[1..]);
    let mixed_raw = format!(
        "{{\"v\":\"{PUSH_VERSION_V2}\",\"extra_top\":{deep_array},\"tokens\":[{pos_tok_arr},{deep_array},{deep_bad_entry_obj},{deep_unknown_valid_entry}]}}"
    );
    let PushGossipActionV2::Upsert(isolated) = parse_push_gossip_v2(
        MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST,
        group_id_hex,
        &mixed_raw,
    )
    .unwrap() else {
        panic!("expected Upsert");
    };
    assert_eq!(isolated, records);
    let mixed_rem_raw = format!(
        "{{\"v\":\"{PUSH_VERSION_V2}\",\"removals\":[{pos_rem_arr},{deep_array},{valid_rem_str}]}}"
    );
    let PushGossipActionV2::Remove(isolated_rem) = parse_push_gossip_v2(
        MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL,
        group_id_hex,
        &mixed_rem_raw,
    )
    .unwrap() else {
        panic!("expected Remove");
    };
    assert_eq!(isolated_rem, removals);

    // Debug output on wire entries and decoded records redacts encrypted_token payloads.
    let wire_entry = isolated[0].to_entry();
    let wire_dbg = format!("{wire_entry:?}");
    let rec_dbg = format!("{:?}", isolated[0]);
    assert!(wire_dbg.contains("<redacted "), "{wire_dbg}");
    assert!(rec_dbg.contains("<redacted "), "{rec_dbg}");
    assert!(!wire_dbg.contains(&wire_entry.encrypted_token));
    assert!(
        !rec_dbg.contains(&hex::encode(&isolated[0].encrypted_token)),
        "decoded Debug output must not leak raw ciphertext hex"
    );

    // Future skew helper boundary check (+1 hour).
    let now = 1_700_000_000_000_u64;
    assert!(is_push_v2_owner_ts_within_future_skew(
        now + PUSH_OWNER_TS_MAX_FUTURE_MS as u64,
        now
    ));
    assert!(!is_push_v2_owner_ts_within_future_skew(
        now + PUSH_OWNER_TS_MAX_FUTURE_MS as u64 + 1,
        now
    ));
    assert!(!is_push_v2_owner_ts_within_future_skew(
        PUSH_RECORD_V2_MAX_OWNER_TS + 1,
        PUSH_RECORD_V2_MAX_OWNER_TS
    ));

    // Kind 447 `have` & request handling.
    let spec_have = push_v2_have_element(&[
        0x59, 0x3c, 0xdb, 0x99, 0x19, 0xed, 0x13, 0x6f, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]);
    assert_eq!(spec_have, "WTzbmRntE28=");
    assert_eq!(
        parse_push_repair_ask_v2(r#"{"v":"marmot-push-v2","tokens":[]}"#),
        Some(HashSet::new())
    );
    assert_eq!(
        parse_push_repair_ask_v2(r#"["marmot-push-v2",[]]"#),
        None,
        "positional JSON arrays must be rejected on v2 repair path"
    );
    assert_eq!(
        parse_push_repair_ask_v2(
            &serde_json::json!({
                "v": PUSH_VERSION_V2,
                "tokens": [valid_push_v2_entry_json()],
            })
            .to_string()
        ),
        None,
        "self-update without `have` draws no repair reply"
    );
    let ask = parse_push_repair_ask_v2(
        &serde_json::to_string(&PushTokenAnnouncePayloadV2 {
            v: PUSH_VERSION_V2.to_owned(),
            tokens: vec![],
            have: vec![spec_have.clone()],
        })
        .unwrap(),
    )
    .expect("announce payload struct parsed");
    assert_eq!(
        ask,
        HashSet::from([[0x59, 0x3c, 0xdb, 0x99, 0x19, 0xed, 0x13, 0x6f]])
    );
    assert_eq!(
        parse_push_repair_ask_v2(r#"{"v":"marmot-push-v2","tokens":[],"have":["WTzbmRntE28"]}"#),
        Some(HashSet::new())
    );
    let ask = parse_push_repair_ask_v2(
        &serde_json::json!({
            "v": PUSH_VERSION_V2,
            "tokens": [],
            "have": [spec_have, "short", 123, "WTzbmRntE28"],
        })
        .to_string(),
    )
    .expect("announce have parsed");
    assert_eq!(
        ask,
        HashSet::from([[0x59, 0x3c, 0xdb, 0x99, 0x19, 0xed, 0x13, 0x6f]])
    );
    // > 4,096 or non-array `have` is ignored while `tokens` still apply.
    let too_many_have = serde_json::json!({
        "v": PUSH_VERSION_V2,
        "tokens": [valid_push_v2_entry_json()],
        "have": vec![spec_have; PUSH_MAX_HAVE_ENTRIES + 1],
    })
    .to_string();
    assert_eq!(parse_push_repair_ask_v2(&too_many_have), None);
    assert!(matches!(
        parse_push_gossip_v2(MARMOT_APP_EVENT_KIND_PUSH_TOKEN_UPDATE, group_id_hex, &too_many_have),
        Ok(PushGossipActionV2::Upsert(ref recs)) if recs == &records
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_v2_kind_446_trigger_codec_padding_batching_and_server_decrypt() {
    let server_sec = server_secret();
    let server_pk_hex = server_pubkey_hex(&server_sec);
    let (sk1, pk1) = derive_test_xwing_keypair(0x31);
    let (sk2, pk2) = derive_test_xwing_keypair(0x32);

    // Batch splitting: 17 real tokens -> 3 gift wraps of (8+1), (8+1), (1+1) chunks.
    let tokens_17: Vec<Vec<u8>> = (0..17_u8)
        .map(|i| {
            encrypted_push_token_v2(PushPlatform::Apns, &[i; 8], &server_pk_hex, &pk1).unwrap()
        })
        .collect();
    let batches_a: Vec<_> = padded_notification_trigger_chunks_v2(&tokens_17).collect();
    let batches_b: Vec<_> = padded_notification_trigger_chunks_v2(&tokens_17).collect();
    assert_eq!(
        batches_a.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![9, 9, 2]
    );
    assert_eq!(batches_b.len(), batches_a.len());
    for ((batch_a, batch_b), real) in batches_a.iter().zip(&batches_b).zip(tokens_17.chunks(8)) {
        assert_eq!(&batch_b[..batch_b.len() - 1], real);
        assert_eq!(batch_a.last().unwrap().len(), PUSH_ENCRYPTED_TOKEN_V2_LEN);
        assert_ne!(
            batch_a.last(),
            batch_b.last(),
            "padding must be fresh CSPRNG"
        );
        let wrap = build_notification_gift_wrap_v2(&server_pk_hex, batch_a)
            .await
            .unwrap()
            .to_verified_nostr_event()
            .unwrap();
        let wrap_bytes = serde_json::to_vec(&wrap).unwrap();
        assert!(
            wrap_bytes.len() <= 65_536,
            "9 v2 chunks (8 real + 1 padding) must fit under 64 KiB NIP-59 ceiling, got {}",
            wrap_bytes.len()
        );
        let server_keys = Keys::new(nostr::prelude::SecretKey::from(server_sec));
        let nostr::nips::nip59::UnwrappedGift { rumor, .. } =
            nostr::nips::nip59::UnwrappedGift::from_gift_wrap(&server_keys, &wrap).unwrap();
        let parsed_chunks = parse_notification_trigger_rumor_v2(&rumor).unwrap();
        assert_eq!(parsed_chunks.len(), batch_a.len());
        assert!(
            parsed_chunks[..real.len()]
                .iter()
                .map(|chunk| chunk.as_slice())
                .eq(real.iter().map(Vec::as_slice)),
            "wrapped batch lost, reordered or duplicated a token"
        );
        assert_eq!(
            parsed_chunks.last().unwrap().as_slice(),
            batch_a.last().unwrap().as_slice()
        );
        assert_ne!(
            notification_trigger_dedup_hash(&parsed_chunks),
            notification_trigger_dedup_hash(
                &parse_notification_trigger_rumor_v2(
                    &build_notification_rumor_v2(Keys::generate().public_key(), batch_b).unwrap()
                )
                .unwrap()
            )
        );
    }

    // 10 chunks exceed the 64 KiB NIP-59 limit (validating PUSH_V2_GIFT_WRAP_TOKEN_LIMIT = 9).
    let oversized_wrap = build_notification_gift_wrap_v2(&server_pk_hex, &tokens_17[..10])
        .await
        .unwrap()
        .to_verified_nostr_event()
        .unwrap();
    assert!(serde_json::to_vec(&oversized_wrap).unwrap().len() > 65_536);

    // Structural kind 446 trigger rejections BEFORE any HPKE work.
    let valid_b64 = build_notification_rumor_content_v2(&tokens_17[..1]).unwrap();
    let v_tag = vec![vec!["v".to_owned(), PUSH_VERSION_V2.to_owned()]];
    assert!(parse_notification_trigger_parts_v2(445, &v_tag, &valid_b64).is_err());
    assert!(parse_notification_trigger_parts_v2(446, &[], &valid_b64).is_err());
    assert!(
        parse_notification_trigger_parts_v2(
            446,
            &[
                vec!["v".to_owned(), PUSH_VERSION_V2.to_owned()],
                vec!["v".to_owned(), PUSH_VERSION_V2.to_owned()],
            ],
            &valid_b64,
        )
        .is_err()
    );
    assert!(
        parse_notification_trigger_parts_v2(
            446,
            &[vec!["v".to_owned(), PUSH_VERSION.to_owned()]],
            &valid_b64,
        )
        .is_err()
    );
    assert!(
        parse_notification_trigger_parts_v2(
            446,
            &[
                vec!["v".to_owned(), PUSH_VERSION_V2.to_owned()],
                vec!["encoding".to_owned(), "base64".to_owned()],
            ],
            &valid_b64,
        )
        .is_err()
    );
    assert!(parse_notification_trigger_parts_v2(446, &v_tag, "not!base64!").is_err());
    assert!(parse_notification_trigger_parts_v2(446, &v_tag, "").is_err());
    assert!(
        parse_notification_trigger_parts_v2(446, &v_tag, &BASE64_STANDARD.encode([0_u8; 2169]))
            .is_err()
    );
    let max_32: Vec<Vec<u8>> = std::iter::repeat_n(tokens_17[0].clone(), 32).collect();
    assert_eq!(
        parse_notification_trigger_parts_v2(
            446,
            &v_tag,
            &build_notification_rumor_content_v2(&max_32).unwrap(),
        )
        .unwrap()
        .len(),
        32
    );
    let over_33 = vec![0xaa_u8; 33 * PUSH_ENCRYPTED_TOKEN_V2_LEN];
    assert!(
        parse_notification_trigger_parts_v2(446, &v_tag, &BASE64_STANDARD.encode(over_33)).is_err()
    );
    assert_eq!(PUSH_V2_MAX_NOTIFICATION_TRIGGER_B64_LEN, 92_588);
    assert!(
        parse_notification_trigger_parts_v2(
            446,
            &v_tag,
            &"A".repeat(PUSH_V2_MAX_NOTIFICATION_TRIGGER_B64_LEN + 1),
        )
        .is_err()
    );

    // Server per-chunk decrypt: handles rotated/grace keypair + skips wrong kem_id,
    // unknown server_key_id, tampered chunk, and random padding independently.
    let tok_k1 =
        encrypted_push_token_v2(PushPlatform::Apns, b"tok-active", &server_pk_hex, &pk1).unwrap();
    let tok_k2 =
        encrypted_push_token_v2(PushPlatform::Fcm, b"tok-grace", &server_pk_hex, &pk2).unwrap();
    let (_, pk3) = derive_test_xwing_keypair(0x33);
    let tok_unknown =
        encrypted_push_token_v2(PushPlatform::Fcm, b"tok-unknown", &server_pk_hex, &pk3).unwrap();
    let mut tok_wrong_kem = tok_k1.clone();
    tok_wrong_kem[0..2].copy_from_slice(&0x0001_u16.to_be_bytes());
    let mut tok_tampered = tok_k2.clone();
    *tok_tampered.last_mut().unwrap() ^= 0xff;
    let padding = vec![0x55_u8; PUSH_ENCRYPTED_TOKEN_V2_LEN];

    let chunks: Vec<[u8; PUSH_ENCRYPTED_TOKEN_V2_LEN]> = vec![
        tok_k1.try_into().unwrap(),
        tok_wrong_kem.try_into().unwrap(),
        tok_unknown.try_into().unwrap(),
        tok_tampered.try_into().unwrap(),
        tok_k2.try_into().unwrap(),
        padding.try_into().unwrap(),
    ];
    let decrypted = decrypt_notification_trigger_chunks_v2(
        &chunks,
        &server_pk_hex,
        &[(&sk1, &pk1), (&sk2, &pk2)],
    );
    assert_eq!(
        decrypted,
        vec![
            (PushPlatform::Apns, b"tok-active".to_vec()),
            (PushPlatform::Fcm, b"tok-grace".to_vec()),
        ]
    );
}

#[test]
fn push_v2_end_to_end_engine_sign_wire_round_trip_and_verify() {
    use cgka_engine::EngineBuilder;
    use cgka_traits::app_components::{LEAF_INSTANCE_COMPONENT_ID, default_group_components};
    use cgka_traits::capabilities::{CapabilityRequirement, RequirementLevel};
    use cgka_traits::engine::{CgkaEngine as _, CreateGroupRequest, SendResult};
    use cgka_traits::error::PeelerError;
    use cgka_traits::group_context::GroupContextSnapshot;
    use cgka_traits::peeler::{PreparedGroupMessage, TransportPeeler};
    use cgka_traits::push_notifications::{
        PUSH_NOTIFICATIONS_V2_CAPABILITY, PUSH_NOTIFICATIONS_V2_FEATURE,
    };
    use cgka_traits::storage::StorageProvider as _;
    use cgka_traits::transport::{
        EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
    };
    use cgka_traits::types::MessageId;
    use storage_sqlite::SqliteAccountStorage;

    struct DummyPeeler;
    impl TransportPeeler for DummyPeeler {
        fn peel_group_message(
            &self,
            msg: &PreparedGroupMessage<'_>,
            _ctx: &GroupContextSnapshot,
        ) -> Result<cgka_traits::ingest::PeeledMessage, PeelerError> {
            Ok(cgka_traits::ingest::PeeledMessage {
                id: msg.message.id.clone(),
                group_id: None,
                sender: None,
                content: cgka_traits::ingest::PeeledContent::MlsMessage {
                    bytes: msg.message.payload.clone(),
                },
                origin: msg.message.clone(),
            })
        }

        fn wrap_group_message(
            &self,
            payload: &EncryptedPayload,
            ctx: &GroupContextSnapshot,
        ) -> Result<TransportMessage, PeelerError> {
            Ok(TransportMessage {
                id: MessageId::new(Sha256::digest(&payload.ciphertext).to_vec()),
                payload: payload.ciphertext.clone(),
                timestamp: Timestamp(0),
                causal_deps: Vec::new(),
                source: TransportSource("dummy".into()),
                envelope: TransportEnvelope::GroupMessage {
                    transport_group_id: ctx.transport_group_id().unwrap_or_default().to_vec(),
                },
            })
        }
    }

    let alice_keys = Keys::generate();
    let alice_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut reg = cgka_engine::feature_registry::FeatureRegistry::new();
    reg.register(
        PUSH_NOTIFICATIONS_V2_FEATURE,
        CapabilityRequirement {
            requires: PUSH_NOTIFICATIONS_V2_CAPABILITY,
            level: RequirementLevel::Optional,
            description: "marmot-push-v2",
        },
    );
    let mut comps: Vec<u16> = default_group_components().into_iter().collect();
    comps.push(LEAF_INSTANCE_COMPONENT_ID);
    let mut alice = EngineBuilder::new(alice_storage.clone())
        .identity(alice_keys.public_key().to_bytes().to_vec())
        .account_identity_proof_signer(
            crate::external_signer::AccountSigner::Local(alice_keys.clone()).as_proof_signer(),
        )
        .protocol_profile(ProtocolProfile::Current)
        .feature_registry(reg)
        .supported_app_components(comps)
        .peeler(Box::new(DummyPeeler))
        .build()
        .unwrap();

    let (gid, created) = alice
        .create_group(CreateGroupRequest {
            name: "e2e push v2".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    if let SendResult::FoundingGroupCreated { .. } = created {}

    let group_id_hex = hex::encode(gid.as_slice());
    let server_sec = server_secret();
    let server_pk_hex = server_pubkey_hex(&server_sec);
    let server_pk_bytes: [u8; 32] = hex::decode(&server_pk_hex).unwrap().try_into().unwrap();
    let (sk, pk) = derive_test_xwing_keypair(0x77);
    let enc_token =
        encrypted_push_token_v2(PushPlatform::Fcm, b"e2e-fcm-token", &server_pk_hex, &pk).unwrap();
    let enc_token_arr: [u8; PUSH_ENCRYPTED_TOKEN_V2_LEN] = enc_token.clone().try_into().unwrap();
    let fp_str = push_token_fingerprint(
        gid.as_slice(),
        &hex::encode(alice.self_id().as_slice()),
        PushPlatform::Fcm,
        b"e2e-fcm-token",
    )
    .unwrap();
    let fp_bytes = fingerprint_bytes(&fp_str).unwrap();

    // Sign a Token record in cgka-engine with raw non-trimmed relay_hint.
    let signed = alice
        .sign_push_record_v2(
            &gid,
            PushPlatform::Fcm.platform_byte(),
            server_pk_bytes,
            fp_bytes,
            1_735_680_000_123,
            PushSignedRecordV2Payload::Token {
                relay_hint: Some("  wss://relay.example  "),
                encrypted_token: &enc_token_arr,
            },
        )
        .unwrap();

    let alice_mls = openmls::group::MlsGroup::load(
        alice_storage.mls_storage(),
        &openmls::group::GroupId::from_slice(gid.as_slice()),
    )
    .unwrap()
    .unwrap();
    let alice_leaf_sig_key = alice_mls
        .own_leaf_node()
        .unwrap()
        .signature_key()
        .as_slice()
        .to_vec();

    // Build wire kind 447/448 JSON and parse strictly back in marmot-app.
    let rec_v2 = GroupPushTokenRecordV2 {
        group_id_hex: group_id_hex.clone(),
        member_id_hex: hex::encode(alice.self_id().as_slice()),
        leaf_index: signed.leaf_index,
        leaf_instance_id_hex: signed.leaf_instance_id.to_hex(),
        platform: PushPlatform::Fcm,
        token_fingerprint: fp_str.clone(),
        server_pubkey_hex: server_pk_hex.clone(),
        relay_hint: Some("  wss://relay.example  ".to_owned()),
        encrypted_token: enc_token,
        owner_ts: 1_735_680_000_123,
        owner_sig: signed.owner_sig.clone(),
    };
    assert_eq!(
        rec_v2
            .record_digest_v2(gid.as_slice(), &alice_leaf_sig_key)
            .unwrap(),
        signed.record_digest_v2
    );

    let wire_json = serde_json::to_string(&PushTokenGossipPayloadV2 {
        v: PUSH_VERSION_V2.to_owned(),
        tokens: vec![rec_v2.to_entry()],
    })
    .unwrap();
    let PushGossipActionV2::Upsert(parsed) = parse_push_gossip_v2(
        MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST,
        &group_id_hex,
        &wire_json,
    )
    .unwrap() else {
        panic!("expected Upsert");
    };
    assert_eq!(parsed.len(), 1);
    let parsed_rec = &parsed[0];
    let verified = alice
        .verify_push_record_v2(
            &gid,
            &cgka_engine::PushRecordV2VerificationInput {
                member_id: alice.self_id().as_slice().try_into().unwrap(),
                leaf_index: parsed_rec.leaf_index,
                leaf_instance_id: LeafInstanceV1::from_hex(&parsed_rec.leaf_instance_id_hex)
                    .unwrap(),
                platform: parsed_rec.platform.platform_byte(),
                server_pubkey: hex::decode(&parsed_rec.server_pubkey_hex)
                    .unwrap()
                    .try_into()
                    .unwrap(),
                token_fingerprint: fingerprint_bytes(&parsed_rec.token_fingerprint).unwrap(),
                owner_ts: parsed_rec.owner_ts,
                payload: PushSignedRecordV2Payload::Token {
                    relay_hint: parsed_rec.relay_hint.as_deref(),
                    encrypted_token: parsed_rec.encrypted_token.as_slice().try_into().unwrap(),
                },
            },
            &parsed_rec.owner_sig,
        )
        .unwrap()
        .expect("wire-decoded record verifies in engine");
    assert_eq!(verified.record_digest_v2, signed.record_digest_v2);

    // Server decrypts the encrypted token carried by the verified record.
    let (dec_platform, dec_tok) = decrypt_push_token_v2(
        &parsed_rec.encrypted_token,
        &parsed_rec.server_pubkey_hex,
        &sk,
        &pk,
    )
    .unwrap();
    assert_eq!(dec_platform, PushPlatform::Fcm);
    assert_eq!(dec_tok, b"e2e-fcm-token");

    // Verify kind 449 removal sign -> JSON -> parse -> engine verify round-trip too.
    let signed_rem = alice
        .sign_push_record_v2(
            &gid,
            PushPlatform::Fcm.platform_byte(),
            server_pk_bytes,
            fp_bytes,
            1_735_680_000_999,
            PushSignedRecordV2Payload::Removal,
        )
        .unwrap();
    let rem_v2 = PushTokenRemovalRecordV2 {
        member_id_hex: hex::encode(alice.self_id().as_slice()),
        leaf_index: signed_rem.leaf_index,
        leaf_instance_id_hex: signed_rem.leaf_instance_id.to_hex(),
        platform: PushPlatform::Fcm,
        token_fingerprint: fp_str,
        server_pubkey_hex: server_pk_hex,
        owner_ts: 1_735_680_000_999,
        owner_sig: signed_rem.owner_sig.clone(),
    };
    let rem_json = serde_json::to_string(&PushTokenRemovalPayloadV2 {
        v: PUSH_VERSION_V2.to_owned(),
        removals: vec![rem_v2.to_entry()],
    })
    .unwrap();
    let PushGossipActionV2::Remove(parsed_rems) = parse_push_gossip_v2(
        MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL,
        &group_id_hex,
        &rem_json,
    )
    .unwrap() else {
        panic!("expected Remove");
    };
    assert_eq!(parsed_rems.len(), 1);
    assert_eq!(
        parsed_rems[0]
            .record_digest_v2(gid.as_slice(), &alice_leaf_sig_key)
            .unwrap(),
        signed_rem.record_digest_v2
    );
    assert!(
        alice
            .verify_push_record_v2(
                &gid,
                &cgka_engine::PushRecordV2VerificationInput {
                    member_id: alice.self_id().as_slice().try_into().unwrap(),
                    leaf_index: parsed_rems[0].leaf_index,
                    leaf_instance_id: LeafInstanceV1::from_hex(
                        &parsed_rems[0].leaf_instance_id_hex
                    )
                    .unwrap(),
                    platform: parsed_rems[0].platform.platform_byte(),
                    server_pubkey: hex::decode(&parsed_rems[0].server_pubkey_hex)
                        .unwrap()
                        .try_into()
                        .unwrap(),
                    token_fingerprint: fingerprint_bytes(&parsed_rems[0].token_fingerprint)
                        .unwrap(),
                    owner_ts: parsed_rems[0].owner_ts,
                    payload: PushSignedRecordV2Payload::Removal,
                },
                &parsed_rems[0].owner_sig,
            )
            .unwrap()
            .is_some()
    );
}
