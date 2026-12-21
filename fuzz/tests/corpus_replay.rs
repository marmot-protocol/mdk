//! Corpus replay and contract regression suite for `marmot-fuzz`.
//!
//! Runs automatically in CI and `just dependents-nextest` whenever any of the
//! fuzzed boundary crates (`transport-nostr-peeler`, `cgka-engine`,
//! `marmot-markdown`, `marmot-app`, `marmot-uniffi`, `nostr-directory`) change.

#![expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]

use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use cgka_traits::app_event::MarmotAppEvent;
use cgka_traits::message::StoredMessagePayload;
use cgka_traits::types::GroupId;
use marmot_account::AccountHome;
use marmot_app::{MarmotApp, MarmotAppConfig, MediaAttachmentReference};
use marmot_fuzz::cursor::BoundedCursor;
use marmot_fuzz::minimize::{DEFAULT_MINIMIZE_MAX_EVALS, minimize_bytes, minimize_bytes_bounded};
use marmot_fuzz::privacy::{
    check_corpus_bytes, check_corpus_path, check_fixture_path, check_report_json,
};
use marmot_fuzz::runner::replay_corpus;
use marmot_fuzz::targets::app_components::{
    Outcome as AppComponentsOutcome, app_components_outcome, fuzz_raw_reinit_request_json_bytes,
};
use marmot_fuzz::targets::marmot_media_events::fuzz_raw_event_json_bytes as fuzz_media_raw_json_bytes;
use marmot_fuzz::targets::marmot_pairing::{
    Outcome as PairingOutcome, fuzz_raw_pairing_json_bytes, marmot_pairing_outcome,
};
use marmot_fuzz::targets::mls_ingest::{
    fixture_determinism_snapshot, fuzz_stored_message_payload_bytes, pq_fixture_summary,
};
use marmot_fuzz::targets::nip19_references::{HRPS, bech32_encode, max_encoded_payload};
use marmot_fuzz::targets::nostr_peeler::fuzz_raw_event_json_bytes as fuzz_peeler_raw_json_bytes;
use marmot_fuzz::targets::pq_app_wire::{
    Outcome as PqAppWireOutcome, fuzz_raw_account_pq_seed_json_bytes,
    fuzz_raw_history_delivery_json_bytes, fuzz_raw_push_gossip_json_bytes,
    fuzz_raw_push_repair_ask_json_bytes, pq_app_wire_outcome,
};
use marmot_fuzz::targets::pq_welcome::{Outcome, pq_welcome_outcome};
use marmot_fuzz::targets::uniffi_media::{
    OFFLINE_LOOPBACK_PORT, build_offline_template_for_port, fuzz_raw_public_event_json_bytes,
    imeta_tag_for_reference, install_mock_keyring, offline_media_deployment,
    offline_relay_url_for_port, open_offline_marmot_for_port, synthetic_v2_reference,
    synthetic_v2_reference_for_port,
};
use marmot_fuzz::targets::{
    fuzz_app_components, fuzz_marmot_media_events, fuzz_marmot_pairing, fuzz_mls_ingest,
    fuzz_nostr_peeler, fuzz_pq_app_wire, fuzz_uniffi_media,
};
use marmot_fuzz::{MAX_INPUT_BYTES, MAX_SEQUENCE_STEPS, TargetId};
use marmot_uniffi::{
    EncryptedMediaVersionFfi, MarmotKitError, MediaLocatorFfi, MessageTagFfi, parse_media_imeta_tag,
};
use storage_sqlite::StoredAppEvent;
use transport_nostr_peeler::{KIND_MARMOT_GROUP_MESSAGE, NostrTransportEvent};

const DETERMINISM_CHILD_ENV: &str = "MARMOT_FUZZ_DETERMINISM_CHILD";

fn corpus_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("corpus")
}

fn fixtures_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

fn fixture_cases(file: &str) -> Vec<serde_json::Value> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fixtures/encrypted-media")
        .join(file);
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("read fixture {}: {err}", path.display()));
    let parsed: serde_json::Value =
        serde_json::from_str(&raw).expect("encrypted-media fixture is valid JSON");
    parsed["cases"].as_array().expect("fixture cases").clone()
}

#[test]
fn nostr_peeler_corpus_replay_and_duplicate_tag_contract() {
    let report = replay_corpus(TargetId::NostrPeeler, &corpus_root())
        .expect("nostr_peeler corpus replay succeeds");
    assert_eq!(
        report.status, "ok",
        "unexpected failure: {:?}",
        report.failure
    );
    assert!(report.corpus_seeds >= 6);

    // Regression: duplicate single-valued tags (`h`, `p`, `e`, `relays`,
    // `expiration`) including valueless duplicates must fail closed cleanly.
    for tag_name in ["h", "p", "e", "relays", "expiration"] {
        let mut duplicate = NostrTransportEvent::new_unsigned_at(
            "22".repeat(32),
            KIND_MARMOT_GROUP_MESSAGE,
            vec![
                vec![tag_name.to_owned()],
                vec![tag_name.to_owned(), "aa".repeat(32)],
            ],
            "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU=".to_owned(),
            1_700_000_000,
        );
        assert!(
            duplicate.single_tag_value(tag_name).is_err(),
            "duplicate tag {tag_name} must never become first/last-wins"
        );
        if tag_name == "h" || tag_name == "expiration" {
            duplicate.tags = vec![
                vec![tag_name.to_owned(), "1700000100".to_owned()],
                vec![tag_name.to_owned(), "1700000200".to_owned()],
            ];
            duplicate.id = duplicate.computed_id();
            assert!(duplicate.to_transport_message().is_err());
        }
    }

    // Clamp regression: oversized input > MAX_INPUT_BYTES must not panic.
    let oversized = vec![0x02_u8; MAX_INPUT_BYTES + 128];
    fuzz_nostr_peeler(&oversized);

    // Bit 7 selects PQ kind 442 inbox sealing without rerouting legacy seeds.
    for seed in [
        &include_bytes!("../corpus/nostr_peeler/seeds/05_mode4_pq_inbox_sealer_published.bin")[..],
        &include_bytes!("../corpus/nostr_peeler/seeds/06_mode4_pq_inbox_sealer_reinit.bin")[..],
    ] {
        assert_ne!(seed[0] & 0x80, 0, "PQ inbox sealer seed must set bit 7");
        fuzz_nostr_peeler(seed);
    }
}

#[test]
fn mls_ingest_corpus_replay_storage_immutability_and_determinism() {
    let report = replay_corpus(TargetId::MlsIngest, &corpus_root())
        .expect("mls_ingest corpus replay succeeds");
    assert_eq!(
        report.status, "ok",
        "unexpected failure: {:?}",
        report.failure
    );
    assert!(report.corpus_seeds >= 9);

    // Ensure the checked-in v2 StoredMessagePayload seed selects mode 0 + raw
    // StoredMessagePayload branch and decodes cleanly before mutation.
    let v2_seed = include_bytes!("../corpus/mls_ingest/seeds/05_mode0_stored_payload_v2.bin");
    let mut cursor = BoundedCursor::new(v2_seed);
    assert!(
        cursor.take_u8() % 20 <= 11,
        "checked-in v2 seed must select wire-projection/stored-payload mode"
    );
    assert!(cursor.take_len(MAX_SEQUENCE_STEPS).max(1) >= 1);
    assert_eq!(
        cursor.take_u8() % 3,
        2,
        "checked-in v2 seed must select raw StoredMessagePayload branch"
    );
    let embedded_v2 = cursor.take_bytes(2048);
    assert!(embedded_v2.starts_with(b"MDKMP"));
    assert!(
        StoredMessagePayload::decode(&embedded_v2).is_ok(),
        "checked-in v2 StoredMessagePayload seed must decode before mutation"
    );

    // Exercise all four weighted MLS sub-modes explicitly under both classical
    // 0x0001 (0x00, 0x0c, 0x0f, 0x12) and PQ 0x0020 + ReInit (bit 7 set:
    // 0x80, 0x8c, 0x8f, 0x92).
    let (pq_suite_a, pq_suite_b, pq_app_len, pq_commit_len) = pq_fixture_summary();
    assert_eq!(pq_suite_a, 0x0020);
    assert_eq!(pq_suite_b, 0x0020);
    assert!(pq_app_len > 0 && pq_commit_len > 0);
    for selector in [
        0x00_u8, 0x0c_u8, 0x0f_u8, 0x12_u8, 0x80_u8, 0x8c_u8, 0x8f_u8, 0x92_u8,
    ] {
        let mut input = vec![selector; 64];
        input[1] = 0x03;
        fuzz_mls_ingest(&input);
    }
}

#[test]
fn mls_ingest_fixture_is_cross_process_deterministic() {
    let exe = std::env::current_exe().expect("resolve current test executable");
    let run_child = || -> serde_json::Value {
        let output = Command::new(&exe)
            .args([
                "--exact",
                "mls_fixture_determinism_child",
                "--nocapture",
                "--ignored",
            ])
            .env(DETERMINISM_CHILD_ENV, "1")
            .output()
            .expect("spawn determinism check subprocess");
        assert!(
            output.status.success(),
            "mls_fixture_determinism_child failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let json_line = stdout
            .lines()
            .find(|line| line.trim_start().starts_with('{'))
            .expect("child subprocess emitted JSON snapshot line");
        serde_json::from_str(json_line).expect("parse child determinism JSON")
    };

    let process_one = run_child();
    let process_two = run_child();
    assert_eq!(
        process_one, process_two,
        "MLS fixture baseline and mutated wire output must be byte-identical across processes"
    );
    assert!(
        process_one["group_a"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(
        process_one["group_b"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert_ne!(process_one["group_a"], process_one["group_b"]);
    assert!(
        process_one["pq_group_a"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(
        process_one["pq_group_b"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert_ne!(process_one["pq_group_a"], process_one["pq_group_b"]);
    assert_ne!(process_one["group_a"], process_one["pq_group_a"]);
    // Classical bob.sql replays generation 31 with triggers suppressed; PQ bob.sql replays 169
    // and then PQ engine hydration writes one openmls_values row (incrementing to 170 via the
    // recreated trigger), rather than firing the insert trigger on all 27/30 replayed rows.
    assert_eq!(process_one["openmls_data_version"], 31);
    assert_eq!(process_one["pq_openmls_data_version"], 170);
}

#[test]
#[ignore = "invoked in isolated child subprocess by cross-process determinism test"]
fn mls_fixture_determinism_child() {
    if std::env::var(DETERMINISM_CHILD_ENV).as_deref() != Ok("1") {
        return;
    }
    let sample_input = b"\x00\x03\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee";
    let snapshot = fixture_determinism_snapshot(sample_input);
    println!(
        "{}",
        serde_json::to_string(&snapshot).expect("serialize snapshot")
    );
}

#[test]
fn marmot_media_events_corpus_replay_and_fixture_parity() {
    let report = replay_corpus(TargetId::MarmotMediaEvents, &corpus_root())
        .expect("marmot_media_events corpus replay succeeds");
    assert_eq!(
        report.status, "ok",
        "unexpected failure: {:?}",
        report.failure
    );
    assert!(report.corpus_seeds >= 3);

    let sender_hex = "11".repeat(32);
    let group_id = GroupId::new(vec![0x33_u8; 16]);

    // Frozen V1 vs V2 decode_received_event contract: invalid V1 rejects the
    // message on kind-9 chat and kind-1111 NIP-22 comment, while invalid V2
    // preserves the message with attachment-local rejection outcomes.
    let invalid_v1_tag = vec![
        "imeta".to_owned(),
        "v encrypted-media-v1".to_owned(),
        "m image/png".to_owned(),
    ];
    let v1_chat = MarmotAppEvent::new(
        sender_hex.clone(),
        1_700_000_000,
        9,
        vec![invalid_v1_tag.clone()],
        "bad v1 chat",
    );
    assert!(
        marmot_app::decode_received_event(
            &v1_chat.encode().expect("encode v1 chat"),
            &sender_hex,
            None,
            &group_id,
            7,
            None,
            &"44".repeat(32),
            1_700_000_001,
            Some(1_700_000_000),
            false,
        )
        .is_none(),
        "invalid V1 media tag must reject carrying kind-9 chat"
    );

    let invalid_v2_tag = vec![
        "imeta".to_owned(),
        "v encrypted-media-v2".to_owned(),
        "m image/png".to_owned(),
    ];
    let v2_comment = MarmotAppEvent::new(
        sender_hex.clone(),
        1_700_000_000,
        1111,
        vec![
            vec!["E".to_owned(), "55".repeat(32)],
            vec!["K".to_owned(), "9".to_owned()],
            invalid_v2_tag.clone(),
        ],
        "bad v2 comment preserves message",
    );
    assert!(
        marmot_app::decode_received_event(
            &v2_comment.encode().expect("encode v2 comment"),
            &sender_hex,
            None,
            &group_id,
            7,
            None,
            &"44".repeat(32),
            1_700_000_001,
            Some(1_700_000_000),
            false,
        )
        .is_some(),
        "invalid V2 media tag must stay attachment-local and preserve message"
    );

    // Ensure shared golden fixtures satisfy the parser contract.
    for file in ["imeta-v1.json", "imeta-v2.json"] {
        for case in fixture_cases(file) {
            let tag: Vec<String> = case["tag"]
                .as_array()
                .expect("tag array")
                .iter()
                .map(|v| v.as_str().expect("tag str").to_owned())
                .collect();
            let epoch = case["source_epoch"].as_u64().expect("source_epoch");
            let parsed = marmot_app::parse_media_attachment(&tag, Some(epoch), false);
            assert_eq!(parsed.is_ok(), case["valid"].as_bool().expect("valid flag"));
        }
    }

    fuzz_marmot_media_events(&[0x00, 0x01, 0x02, 0x03]);
}

#[tokio::test]
async fn uniffi_media_corpus_replay_and_offline_marmot_boundary() {
    let report = replay_corpus(TargetId::UniffiMedia, &corpus_root())
        .expect("uniffi_media corpus replay succeeds");
    assert_eq!(
        report.status, "ok",
        "unexpected failure: {:?}",
        report.failure
    );
    assert!(report.corpus_seeds >= 4);

    fuzz_uniffi_media(&[0x00, 0x01, 0x02, 0x03]);
    let seed_03 = include_bytes!("../corpus/uniffi_media/seeds/03_mode2_public_event_and_hex.bin");
    let mut c03 = BoundedCursor::new(seed_03);
    assert_eq!(c03.take_u8() % 4, 2);
    assert_eq!(c03.take_string(300), "deadbeef");
    assert_eq!(c03.rest(), br#"{"id":"00","kind":1}"#);
    fuzz_uniffi_media(seed_03);
    fuzz_uniffi_media(include_bytes!(
        "../corpus/uniffi_media/seeds/04_mode3_offline_marmot_media.bin"
    ));

    // Verify FFI tag parse parity against the shared fixtures.
    for file in ["imeta-v1.json", "imeta-v2.json"] {
        for case in fixture_cases(file) {
            let tag: Vec<String> = case["tag"]
                .as_array()
                .expect("tag array")
                .iter()
                .map(|v| v.as_str().expect("tag str").to_owned())
                .collect();
            let epoch = case["source_epoch"].as_u64().expect("source_epoch");
            let res = parse_media_imeta_tag(MessageTagFfi { values: tag }, epoch);
            assert_eq!(res.is_ok(), case["valid"].as_bool().expect("valid flag"));
        }
    }

    // Exercise real offline AccountHome + solo V2 group + seeded mixed
    // accepted/rejected imeta tags through `Marmot::build_media_imeta_tag`
    // and `Marmot::list_media` without DNS or socket I/O.
    install_mock_keyring();
    let dir = tempfile::Builder::new()
        .prefix("marmot-fuzz-uniffi-")
        .tempdir()
        .expect("create private temp dir");
    let deployment = offline_media_deployment();
    let account = AccountHome::open_with_keychain(dir.path(), deployment.keychain_service.clone())
        .expect("open offline AccountHome")
        .create_nostr_account()
        .expect("create synthetic offline account");

    let kit = open_offline_marmot_for_port(dir.path(), OFFLINE_LOOPBACK_PORT, deployment.clone());
    kit.start().await.expect("start offline kit");
    let group_id_hex = kit
        .create_group(
            account.label.clone(),
            "offline-test-group".to_owned(),
            Vec::new(),
            None,
        )
        .await
        .expect("create offline solo group")
        .group_id_hex
        .expect("solo offline group creation yields group_id_hex");

    // (a) Valid V2 reference builds cleanly and round-trips through parse_media_imeta_tag.
    let valid_v2 = synthetic_v2_reference(0x19, "photo.png", "image/png");
    let built_tag = kit
        .build_media_imeta_tag(
            account.label.clone(),
            group_id_hex.clone(),
            valid_v2.clone(),
        )
        .await
        .expect("valid V2 reference builds imeta tag on V2 group");
    let reparsed = parse_media_imeta_tag(built_tag, valid_v2.source_epoch)
        .expect("built tag round-trips via parse_media_imeta_tag");
    assert_eq!(
        MediaAttachmentReference::from(reparsed),
        MediaAttachmentReference::from(valid_v2.clone())
    );

    // (b) V1 reference on a V2 group fails closed with InvalidMediaReference.
    // Use a public IPv4 literal (parsed purely in memory with zero DNS/sockets)
    // so V1 loopback rejection does not shadow the V1-vs-V2 policy check.
    let mut wrong_v1 = valid_v2.clone();
    wrong_v1.version = EncryptedMediaVersionFfi::V1;
    wrong_v1.locators = vec![MediaLocatorFfi {
        kind: "blossom-v1".to_owned(),
        value: format!("https://1.1.1.1/{}.bin", wrong_v1.ciphertext_sha256),
    }];
    let v1_err = kit
        .build_media_imeta_tag(account.label.clone(), group_id_hex.clone(), wrong_v1)
        .await
        .expect_err("V1 reference must fail on V2 group");
    assert!(
        matches!(v1_err, MarmotKitError::InvalidMediaReference { .. }),
        "expected InvalidMediaReference, got {v1_err:?}"
    );

    // (c) Mutated invalid reference with canary strings fails closed without leaking payloads.
    let mut canary_ref = valid_v2.clone();
    canary_ref.locators = vec![MediaLocatorFfi {
        kind: "canary_unknown_token_88".to_owned(),
        value: "https://canary-media-host-99.example/canary_secret_file_77.bin".to_owned(),
    }];
    canary_ref.file_name = "canary_secret_file_77.bin".to_owned();
    let invalid_err = kit
        .build_media_imeta_tag(account.label.clone(), group_id_hex.clone(), canary_ref)
        .await
        .expect_err("disallowed locator kind / mutated reference must fail");
    let err_text = invalid_err.to_string();
    assert!(err_text.len() <= 256);
    assert!(!err_text.contains("canary_unknown_token_88"));
    assert!(!err_text.contains("canary-media-host-99.example"));
    assert!(!err_text.contains("canary_secret_file_77.bin"));

    kit.shutdown_and_close()
        .await
        .expect("shutdown and close offline kit before seeding app event");
    drop(kit);

    // (d) Seed stored app message carrying accepted (0), rejected (1), accepted (2)
    // imeta tags and verify Marmot::list_media preserves attachment_index & metadata.
    let app = MarmotApp::try_with_relays_and_account_home_and_config(
        dir.path(),
        vec![offline_relay_url_for_port(OFFLINE_LOOPBACK_PORT)],
        AccountHome::open_with_keychain(dir.path(), deployment.keychain_service.clone())
            .expect("reopen AccountHome"),
        MarmotAppConfig::default()
            .with_allow_loopback_relay_endpoints(true)
            .with_public_avatar_acquisition(false)
            .with_deployment(deployment.clone().into()),
    )
    .expect("open MarmotApp for synthetic message seed")
    .with_offline_noop_relay_client_for_test();
    let second_v2 = synthetic_v2_reference(0x4b, "report.pdf", "application/pdf");
    app.record_app_event_for_test(
        &account.label,
        &StoredAppEvent {
            group_id_hex: group_id_hex.clone(),
            message_id_hex: "55".repeat(32),
            source_message_id_hex: Some("66".repeat(32)),
            source_epoch: Some(0),
            direction: "received".to_owned(),
            sender: account.account_id_hex.clone(),
            plaintext: "caption for gallery".to_owned(),
            kind: 9,
            tags: vec![
                imeta_tag_for_reference(&valid_v2),
                vec!["imeta".to_owned(), "v future".to_owned()],
                imeta_tag_for_reference(&second_v2),
            ],
            recorded_at: 1_700_000_100,
            received_at: 1_700_000_101,
            origin_commit_id: None,
            moderation_grant: false,
            sender_signature_key: None,
        },
    )
    .expect("seed mixed accepted/rejected imeta StoredAppEvent");
    app.close_storage().expect("close MarmotApp storage");
    drop(app);

    let kit = open_offline_marmot_for_port(dir.path(), OFFLINE_LOOPBACK_PORT, deployment);
    let media = kit
        .list_media(account.label, group_id_hex.clone(), Some(10))
        .expect("list_media succeeds against offline stored message");
    assert_eq!(media.len(), 2);
    assert_eq!(media[0].attachment_index, 0);
    assert_eq!(media[0].message_id_hex, "55".repeat(32));
    assert_eq!(media[0].group_id_hex, group_id_hex);
    assert_eq!(media[0].sender, account.account_id_hex);
    assert_eq!(media[0].caption.as_deref(), Some("caption for gallery"));
    assert_eq!(media[0].recorded_at, 1_700_000_100);
    assert_eq!(media[0].received_at, 1_700_000_101);
    assert_eq!(
        MediaAttachmentReference::from(media[0].reference.clone()),
        MediaAttachmentReference::from(valid_v2)
    );
    assert_eq!(media[1].attachment_index, 2);
    assert_eq!(
        MediaAttachmentReference::from(media[1].reference.clone()),
        MediaAttachmentReference::from(second_v2)
    );

    kit.shutdown_and_close()
        .await
        .expect("shutdown and close offline kit");
    drop(kit);
}

#[tokio::test]
async fn uniffi_media_offline_fixture_makes_zero_tcp_connections() {
    let listener =
        std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback listener");
    listener
        .set_nonblocking(true)
        .expect("set nonblocking loopback listener");
    let port = listener.local_addr().expect("listener local addr").port();

    let drain_connections = || -> usize {
        let mut accepted = 0_usize;
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    drop(stream);
                    accepted += 1;
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(err) => panic!("unexpected listener accept error: {err}"),
            }
        }
        accepted
    };

    let tpl = build_offline_template_for_port(port, None);
    assert_eq!(
        drain_connections(),
        0,
        "offline fixture template creation must open 0 TCP connections"
    );

    let dir = tpl.materialize();
    let kit = open_offline_marmot_for_port(dir.path(), port, tpl.deployment().clone());

    kit.start().await.expect("start offline kit");
    assert_eq!(
        drain_connections(),
        0,
        "Marmot::start under offline noop relay client with AllowLoopback must open 0 TCP connections"
    );

    let valid_v2 = synthetic_v2_reference_for_port(port, 0x29, "diagram.png", "image/png");
    let tag = kit
        .build_media_imeta_tag(
            tpl.account_label().to_owned(),
            tpl.group_id_hex().to_owned(),
            valid_v2.clone(),
        )
        .await
        .expect("build_media_imeta_tag succeeds offline");
    let reparsed = parse_media_imeta_tag(tag, valid_v2.source_epoch)
        .expect("built tag round-trips through parse_media_imeta_tag");
    assert_eq!(
        MediaAttachmentReference::from(reparsed),
        MediaAttachmentReference::from(valid_v2)
    );
    assert_eq!(
        drain_connections(),
        0,
        "build_media_imeta_tag must open 0 TCP connections"
    );

    let media = kit
        .list_media(
            tpl.account_label().to_owned(),
            tpl.group_id_hex().to_owned(),
            Some(8),
        )
        .expect("list_media succeeds offline");
    assert_eq!(media.len(), 2);
    assert_eq!(media[0].attachment_index, 0);
    assert_eq!(media[1].attachment_index, 2);
    assert_eq!(
        drain_connections(),
        0,
        "list_media must open 0 TCP connections"
    );

    kit.shutdown_and_close()
        .await
        .expect("shutdown and close offline kit");
    drop(kit);
    assert_eq!(
        drain_connections(),
        0,
        "shutdown_and_close must open 0 TCP connections"
    );
}

#[test]
fn raw_json_entrypoints_enforce_collection_and_depth_bounds_before_decoding() {
    let elems_67: Vec<String> = std::iter::once("\"t\"".to_owned())
        .chain((0..66).map(|i| format!("\"v{i}\"")))
        .collect();
    let inner_67_json = format!(
        "{{\"id\":\"{0}\",\"pubkey\":\"{0}\",\"created_at\":1700000000,\"kind\":9,\"tags\":[[{1}]],\"content\":\"hi\"}}",
        "11".repeat(32),
        elems_67.join(",")
    );

    let elems_64: Vec<String> = std::iter::once("\"t\"".to_owned())
        .chain((0..63).map(|i| format!("\"v{i}\"")))
        .collect();
    let inner_64_json = format!(
        "{{\"id\":\"{0}\",\"pubkey\":\"{0}\",\"created_at\":1700000000,\"kind\":9,\"tags\":[[{1}]],\"content\":\"hi\"}}",
        "11".repeat(32),
        elems_64.join(",")
    );

    let elems_65_array = format!(
        "[{}]",
        (0..65).map(|i| i.to_string()).collect::<Vec<_>>().join(",")
    );
    let depth_17_array = format!("{}0{}", "[".repeat(17), "]".repeat(17));
    let depth_17_object = format!("{}0{}", "{\"k\":".repeat(17), "}".repeat(17));
    let depth_16_array = format!("{}0{}", "[".repeat(16), "]".repeat(16));

    for valid in [&inner_64_json, &depth_16_array] {
        let payload = valid.as_bytes();
        assert!(fuzz_peeler_raw_json_bytes(payload));
        assert!(fuzz_media_raw_json_bytes(payload, 0, false));
        assert!(fuzz_raw_public_event_json_bytes(payload));
        assert!(fuzz_stored_message_payload_bytes(payload));
        assert!(fuzz_raw_pairing_json_bytes(452, payload));
        assert!(fuzz_raw_reinit_request_json_bytes(payload));
        assert!(fuzz_raw_push_repair_ask_json_bytes(payload));
        assert!(fuzz_raw_push_gossip_json_bytes(447, payload));
        assert!(fuzz_raw_account_pq_seed_json_bytes(payload));
        assert!(fuzz_raw_history_delivery_json_bytes(payload));
    }

    for over_bound in [
        &inner_67_json,
        &elems_65_array,
        &depth_17_array,
        &depth_17_object,
    ] {
        let payload = over_bound.as_bytes();
        assert!(
            !fuzz_peeler_raw_json_bytes(payload),
            "nostr_peeler must reject over-bound raw JSON before deserialization"
        );
        assert!(
            !fuzz_media_raw_json_bytes(payload, 0, false),
            "marmot_media_events must reject over-bound raw JSON before decode_received_event"
        );
        assert!(
            !fuzz_raw_public_event_json_bytes(payload),
            "uniffi_media must reject over-bound raw JSON before verify_public_nostr_event_json"
        );
        assert!(
            !fuzz_stored_message_payload_bytes(payload),
            "mls_ingest must reject over-bound non-MDKMP legacy JSON before StoredMessagePayload::decode"
        );
        assert!(
            !fuzz_raw_pairing_json_bytes(452, payload),
            "marmot_pairing must reject over-bound raw JSON before PairingMessage::from_content"
        );
        assert!(
            !fuzz_raw_reinit_request_json_bytes(payload),
            "app_components must reject over-bound raw JSON before ReInitKeyPackageRequestV1::decode"
        );
        assert!(
            !fuzz_raw_push_repair_ask_json_bytes(payload),
            "pq_app_wire must reject over-bound raw JSON before parse_push_repair_ask_v2"
        );
        assert!(
            !fuzz_raw_push_gossip_json_bytes(447, payload),
            "pq_app_wire must reject over-bound raw JSON before parse_push_gossip_v2"
        );
        assert!(
            !fuzz_raw_account_pq_seed_json_bytes(payload),
            "pq_app_wire must reject over-bound raw JSON before decode_account_pq_seed"
        );
        assert!(
            !fuzz_raw_history_delivery_json_bytes(payload),
            "pq_app_wire must reject over-bound raw JSON before HistoryDelivery::decode"
        );

        let mut mdkmp_framed = b"MDKMP".to_vec();
        mdkmp_framed.extend_from_slice(payload);
        assert!(
            fuzz_stored_message_payload_bytes(&mdkmp_framed),
            "MDKMP binary prefix must bypass legacy JSON bounds"
        );

        let mut peeler_in = vec![0x00_u8];
        peeler_in.extend_from_slice(payload);
        fuzz_nostr_peeler(&peeler_in);

        // Selector 2 -> fuzz_decode_received_event; epoch (8B) + loopback (1B) + raw branch (true = 1B).
        let mut media_in = vec![0x02_u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];
        media_in.extend_from_slice(payload);
        fuzz_marmot_media_events(&media_in);

        // Selector 2 -> fuzz_public_event_and_reference_conversions; take_string(300) consumes a 2-byte LE u16 length (0).
        let mut uniffi_in = vec![0x02_u8, 0x00, 0x00];
        uniffi_in.extend_from_slice(payload);
        fuzz_uniffi_media(&uniffi_in);

        // Mode 0 (wire/payload projection), steps=1, raw wire branch (2 % 3 == 2), u16 LE length.
        let mut mls_in = vec![0x00_u8, 0x01, 0x02];
        let payload_len = u16::try_from(payload.len()).expect("test JSON payload fits u16");
        mls_in.extend_from_slice(&payload_len.to_le_bytes());
        mls_in.extend_from_slice(payload);
        fuzz_mls_ingest(&mls_in);

        let mut pairing_in = vec![0x00_u8, 0x00];
        pairing_in.extend_from_slice(payload);
        fuzz_marmot_pairing(&pairing_in);

        let mut reinit_in = vec![0x06_u8];
        reinit_in.extend_from_slice(payload);
        fuzz_app_components(&reinit_in);

        for prefix in [&[0x00_u8][..], &[0x02, 0x00], &[0x05], &[0x06]] {
            let mut wire_in = prefix.to_vec();
            wire_in.extend_from_slice(payload);
            fuzz_pq_app_wire(&wire_in);
        }
    }
}

#[test]
fn marmot_markdown_corpus_replays_through_received_message_conversion() {
    let synthetic = marmot_fuzz::targets::marmot_markdown::synthetic_seeds();
    assert_eq!(synthetic.len(), 2);
    assert_eq!(
        marmot_fuzz::privacy::sha256_hex(&synthetic[0]),
        "0acf14a125e1a1602a24787f42a91a001485d92c6948926b9cc42409e8ab825e"
    );
    assert_eq!(
        marmot_fuzz::privacy::sha256_hex(&synthetic[1]),
        "961585e98f308631258d97f3bd5959343d1314f0d69a6b13956c3f64b04d1d13"
    );
    for seed in &synthetic {
        check_corpus_bytes(seed).expect("synthetic markdown seed passes privacy and size checks");
    }

    let report = replay_corpus(TargetId::MarmotMarkdown, &corpus_root())
        .expect("marmot_markdown corpus replay succeeds");
    assert_eq!(
        report.status, "ok",
        "unexpected failure: {:?}",
        report.failure
    );
    assert!(report.corpus_seeds >= 17);
}

fn seed_files(target: &str) -> Vec<(String, Vec<u8>)> {
    let dir = corpus_root().join(target).join("seeds");
    let mut seeds: Vec<(String, Vec<u8>)> = std::fs::read_dir(&dir)
        .unwrap_or_else(|err| panic!("read {}: {err}", dir.display()))
        .map(|entry| {
            let path = entry.expect("seed entry").path();
            let name = path
                .file_name()
                .expect("seed name")
                .to_string_lossy()
                .into_owned();
            (name, std::fs::read(&path).expect("read seed"))
        })
        .collect();
    seeds.sort();
    seeds
}

/// Each seed's name says whether its header check admits it; a seed whose
/// outcome flips no longer covers the branch it was written for.
#[test]
fn image_headers_corpus_replays_and_seeds_reach_their_branches() {
    let report = replay_corpus(TargetId::ImageHeaders, &corpus_root())
        .expect("image_headers corpus replay succeeds");
    assert_eq!(
        report.status, "ok",
        "unexpected failure: {:?}",
        report.failure
    );
    let seeds = seed_files("image_headers");
    assert!(report.corpus_seeds >= 24 && seeds.len() >= 24);
    let declared_types = [
        None,
        Some("image/png"),
        Some("image/jpeg"),
        Some("image/gif"),
        Some("image/webp"),
        Some("IMAGE/PNG"),
        Some("image/tiff"),
    ];
    for (name, bytes) in &seeds {
        let (mode, image) = bytes.split_first().expect("mode byte");
        let admitted = if mode % 2 == 0 {
            marmot_app::inspect_image(image).is_ok()
        } else {
            let declared = declared_types[usize::from(mode / 2) % declared_types.len()];
            marmot_app::validate_avatar_image(image.to_vec(), declared).is_ok()
        };
        let rejected_by_name = [
            "over_",
            "truncated",
            "without_frame",
            "bad_block",
            "not_an_image",
            "declared_jpeg",
            "declared_tiff",
        ]
        .iter()
        .any(|marker| name.contains(marker));
        assert_eq!(admitted, !rejected_by_name, "{name}: admitted = {admitted}");
    }
}

/// Pins what each raw-text seed decodes to in its context, and that the
/// harness's bech32 encoder agrees with nostr's for every NIP-19 family.
#[test]
fn nip19_references_corpus_replays_and_seeds_decode_as_named() {
    use nostr::nips::nip19::{Nip19Event, Nip19Profile, ToBech32};
    use nostr_directory::{ReferenceContext, ReferenceTarget, decode_reference};

    let report = replay_corpus(TargetId::Nip19References, &corpus_root())
        .expect("nip19_references corpus replay succeeds");
    assert_eq!(
        report.status, "ok",
        "unexpected failure: {:?}",
        report.failure
    );
    let seeds = seed_files("nip19_references");
    assert!(report.corpus_seeds >= 30 && seeds.len() >= 30);

    let expected: &[(&str, &str)] = &[
        ("01_event_hex_id.bin", "event"),
        ("02_event_note.bin", "event"),
        ("03_event_nevent_with_hints.bin", "event"),
        ("04_event_naddr_addressable.bin", "coordinate"),
        ("05_event_naddr_replaceable_empty_d.bin", "coordinate"),
        ("06_event_naddr_unsupported_kind.bin", "error"),
        ("07_event_prefixed_padded.bin", "event"),
        // rust-nostr's generic `Nip19` dispatch matches the prefix
        // case-sensitively, so an all-uppercase note fails here even though
        // BIP-173 allows it and the identity context accepts uppercase
        // npub/nprofile. Pinned so a change in either direction is seen.
        ("08_event_uppercase.bin", "error"),
        ("09_event_bad_checksum.bin", "error"),
        ("10_event_identity_family.bin", "error"),
        ("11_event_over_length_budget.bin", "error"),
        ("12_event_empty.bin", "error"),
        ("13_identity_hex_key.bin", "identity"),
        ("14_identity_nprofile.bin", "identity"),
        ("15_identity_prefixed_nprofile.bin", "identity"),
        ("16_identity_event_family.bin", "error"),
        ("17_identity_over_1023.bin", "error"),
    ];
    for (name, outcome) in expected {
        let bytes = &seeds
            .iter()
            .find(|(seed, _)| seed == name)
            .unwrap_or_else(|| panic!("missing seed {name}"))
            .1;
        let (mode, text) = bytes.split_first().unwrap_or((&0, &[]));
        let context = if mode % 3 == 0 {
            ReferenceContext::Event
        } else {
            ReferenceContext::Identity
        };
        let decoded = decode_reference(&String::from_utf8_lossy(text), context);
        let actual = match decoded.map(|decoded| decoded.target) {
            Ok(ReferenceTarget::Event(_)) => "event",
            Ok(ReferenceTarget::Coordinate(_)) => "coordinate",
            Ok(ReferenceTarget::Identity(_)) => "identity",
            Err(_) => "error",
        };
        assert_eq!(actual, *outcome, "{name}");
    }

    // Mode-2 seeds: (name, prefix) — the second byte picks the prefix.
    let encoded: &[(&str, &str)] = &[
        ("18_tlv_nevent_well_formed.bin", "nevent"),
        ("19_tlv_nevent_length_past_end.bin", "nevent"),
        ("20_tlv_nevent_short_id.bin", "nevent"),
        ("21_tlv_naddr_long_identifier.bin", "naddr"),
        ("22_tlv_naddr_kind_wrong_width.bin", "naddr"),
        ("23_tlv_nprofile_many_relays.bin", "nprofile"),
        ("24_tlv_nprofile_relay_not_utf8.bin", "nprofile"),
        ("25_tlv_unknown_types.bin", "nevent"),
        ("26_bare_secret_key_payload.bin", "nsec"),
        ("27_bare_public_key_payload.bin", "npub"),
        ("28_bare_note_short.bin", "note"),
        ("29_nrelay_payload.bin", "nrelay"),
        ("30_max_encoded_payload.bin", "nprofile"),
    ];
    for (name, hrp) in encoded {
        let bytes = &seeds
            .iter()
            .find(|(seed, _)| seed == name)
            .unwrap_or_else(|| panic!("missing seed {name}"))
            .1;
        assert_eq!(bytes[0] % 3, 2, "{name} is a mode-2 seed");
        assert_eq!(HRPS[usize::from(bytes[1]) % HRPS.len()], *hrp, "{name}");
    }
    assert_eq!(
        seeds.len(),
        expected.len() + encoded.len(),
        "every seed has a named outcome"
    );
    let at_cap = &seeds
        .iter()
        .find(|(seed, _)| seed == "30_max_encoded_payload.bin")
        .expect("cap seed")
        .1;
    assert_eq!(at_cap.len() - 3, max_encoded_payload("nprofile"));
    // The cap is tight: one more byte would cross the 1023-character ceiling.
    for hrp in HRPS {
        let cap = max_encoded_payload(hrp);
        assert!(bech32_encode(hrp, &vec![0; cap]).len() <= 1023, "{hrp}");
        assert!(bech32_encode(hrp, &vec![0; cap + 1]).len() > 1023, "{hrp}");
    }

    let keys = nostr::prelude::Keys::parse(&"33".repeat(32)).expect("synthetic key");
    let public_key = keys.public_key();
    let event_id = nostr::prelude::EventId::from_slice(&[0x11; 32]).expect("event id");
    let relay = nostr::prelude::RelayUrl::parse("wss://relay.example").expect("relay");
    let cases = [
        (
            "note",
            event_id.to_bytes().to_vec(),
            event_id.to_bech32().expect("note"),
        ),
        (
            "npub",
            public_key.to_bytes().to_vec(),
            public_key.to_bech32().expect("npub"),
        ),
        (
            "nsec",
            keys.secret_key().to_secret_bytes().to_vec(),
            keys.secret_key().to_bech32().expect("nsec"),
        ),
    ];
    for (hrp, payload, reference) in cases {
        assert_eq!(bech32_encode(hrp, &payload), reference, "{hrp}");
    }
    let profile = Nip19Profile::new(public_key, [relay.clone()]);
    let mut profile_tlv = vec![0, 32];
    profile_tlv.extend(public_key.to_bytes());
    profile_tlv.extend([1, 19]);
    profile_tlv.extend(b"wss://relay.example");
    assert_eq!(
        bech32_encode("nprofile", &profile_tlv),
        profile.to_bech32().expect("nprofile")
    );
    let event = Nip19Event::new(event_id).relays([relay]);
    let mut event_tlv = vec![0, 32];
    event_tlv.extend(event_id.to_bytes());
    event_tlv.extend([1, 19]);
    event_tlv.extend(b"wss://relay.example");
    assert_eq!(
        bech32_encode("nevent", &event_tlv),
        event.to_bech32().expect("nevent")
    );
}

/// Pins the verdict each seed's body gets, so a seed whose kind or open class
/// flips no longer passes for the branch it was written for. ZIP and
/// disk-image seeds also pin how many reads the sniffer makes (a directory
/// scan is a third read), and seeds named for a stopped reader pin the read
/// they stop in: 0 is the head, 1 the ZIP tail or disk-image trailer, 2 the
/// ZIP directory.
#[test]
fn attachment_sniff_corpus_replays_and_seeds_reach_their_branches() {
    use marmot_app::{
        AttachmentKind as K, AttachmentOpenClass as C, AttachmentVerification, display_file_name,
    };
    use marmot_fuzz::targets::attachment_sniff::{decode_input, sniff_reads, sniff_stopping};

    let report = replay_corpus(TargetId::AttachmentSniff, &corpus_root())
        .expect("attachment_sniff corpus replay succeeds");
    assert_eq!(
        report.status, "ok",
        "unexpected failure: {:?}",
        report.failure
    );
    let expected: &[(&str, K, C, Option<&str>)] = &[
        ("01", K::Jpeg, C::Media, Some("photo.jpg")),
        ("02", K::Png, C::Media, None),
        ("03", K::Gif, C::Media, None),
        ("04", K::Webp, C::Media, None),
        ("05", K::Heic, C::Media, Some("IMG_0001.heic")),
        ("06", K::Avif, C::Media, None),
        ("07", K::Mp4, C::Media, None),
        ("08", K::Mp4, C::Media, Some("clip.mov")),
        ("09", K::Mp4, C::Media, None),
        ("10", K::PlainText, C::Document, None),
        ("11", K::M4a, C::Media, None),
        ("12", K::M4a, C::Media, Some("voice.aac")),
        ("13", K::Mp3, C::Media, None),
        ("14", K::Mp3, C::Media, None),
        ("15", K::Ogg, C::Media, Some("voice.opus")),
        ("16", K::Wave, C::Media, None),
        ("17", K::Pdf, C::Document, None),
        ("18", K::PlainText, C::Document, Some("notes.md")),
        ("19", K::PlainText, C::Document, None),
        ("20", K::Unknown, C::Document, Some("short.bin")),
        ("21", K::Zip, C::Document, Some("report.docx")),
        ("22", K::Apk, C::RunsCode, Some("game.apk")),
        ("23", K::Zip, C::RunsCode, None),
        ("24", K::Zip, C::Archive, None),
        ("25", K::Zip, C::Archive, None),
        ("26", K::Zip, C::Archive, None),
        ("27", K::Zip, C::Archive, None),
        ("28", K::Apk, C::RunsCode, None),
        ("29", K::Executable, C::RunsCode, Some("readme.bin")),
        ("30", K::Executable, C::RunsCode, None),
        ("31", K::Executable, C::RunsCode, Some("invoice.exe")),
        ("32", K::PlainText, C::Document, None),
        ("33", K::Executable, C::RunsCode, None),
        ("34", K::Executable, C::RunsCode, Some("run.command")),
        ("35", K::Executable, C::RunsCode, None),
        ("36", K::Executable, C::RunsCode, None),
        ("37", K::Executable, C::RunsCode, None),
        ("38", K::Executable, C::RunsCode, None),
        ("39", K::Unknown, C::Document, Some("song.bin")),
        ("40", K::Unknown, C::Document, Some("data.sqlite")),
        ("41", K::Png, C::Media, Some("photogpj.png")),
        ("42", K::Png, C::Media, Some("index.png")),
        ("43", K::PlainText, C::RunsCode, Some("page.html")),
        ("44", K::Jpeg, C::Media, None),
        ("45", K::Jpeg, C::Media, Some("attachment.jpg")),
        ("46", K::Unknown, C::Document, None),
        ("47", K::Apk, C::RunsCode, None),
        ("48", K::Zip, C::RunsCode, None),
        ("49", K::PlainText, C::Document, None),
        ("50", K::Apk, C::RunsCode, None),
        ("51", K::Zip, C::RunsCode, None),
        ("52", K::Executable, C::RunsCode, None),
        ("53", K::Apk, C::RunsCode, None),
        ("54", K::Jpeg, C::Media, Some("photo.jpg")),
        ("55", K::Zip, C::RunsCode, Some("report.docx")),
        ("56", K::Zip, C::Archive, Some("bundle.zip")),
        ("57", K::Zip, C::Archive, None),
        ("58", K::Zip, C::Archive, None),
        ("59", K::Zip, C::Archive, None),
        ("60", K::Ogg, C::Media, Some("recording.ogg")),
        ("61", K::Ogg, C::Media, Some("song.oga")),
        ("62", K::Ogg, C::Media, Some("voice.ogg")),
        ("63", K::Unknown, C::Document, Some("clip.ogv")),
        ("64", K::Unknown, C::Document, Some("clip.bin")),
        ("65", K::Unknown, C::Document, Some("voice.ogg")),
        ("66", K::Pdf, C::Document, Some("invoice.pdf.pdf")),
        (
            "67",
            K::Jpeg,
            C::Media,
            Some("photo.jpg.abcdefghijklmnopq.jpg"),
        ),
        ("68", K::Unknown, C::Document, Some("data.abcdefghijklmnop")),
        ("69", K::Unknown, C::RunsCode, Some("reportfdp.exe")),
        ("70", K::PlainText, C::RunsCode, Some("SETUP.exe")),
        ("71", K::PlainText, C::Document, None),
        ("72", K::Executable, C::RunsCode, Some("run.exe")),
        ("73", K::Unknown, C::RunsCode, Some("game.apk")),
        ("74", K::Executable, C::RunsCode, Some("photo.bin")),
        ("75", K::Apk, C::RunsCode, Some("setup.apk")),
    ];
    // Reads with each served whole: head, tail and directory for a ZIP whose
    // directory is scanned; head and tail for one whose record is ambiguous,
    // over the scan limit, ZIP64 or not ending at the record; head and
    // trailer probe for a disk image.
    let reads: &[(&str, usize)] = &[
        ("21", 3),
        ("22", 3),
        ("23", 3),
        ("24", 2),
        ("25", 2),
        ("26", 2),
        ("27", 2),
        ("28", 3),
        ("37", 2),
        ("54", 1),
        ("55", 3),
        ("56", 2),
        ("57", 3),
        ("58", 3),
        ("59", 2),
    ];
    let seeds = seed_files("attachment_sniff");
    let regressions = std::fs::read_dir(corpus_root().join("attachment_sniff/regressions"))
        .map_or(0, Iterator::count);
    assert_eq!(report.corpus_seeds, seeds.len() + regressions);
    assert_eq!(
        seeds.len(),
        expected.len(),
        "every seed has a pinned verdict"
    );
    for ((name, raw), (prefix, kind, class, file_name)) in seeds.iter().zip(expected) {
        assert!(name.starts_with(prefix), "{name} is pinned as {prefix}");
        let input = decode_input(raw);
        let verdict = AttachmentVerification::of_bytes(&input.body, &input.declared, &input.name);
        assert_eq!(
            (verdict.kind, verdict.open_class),
            (*kind, *class),
            "{name}"
        );
        if let Some(file_name) = file_name {
            assert_eq!(verdict.file_name, *file_name, "{name}");
        }
        if name.contains("name_over_128") {
            assert_eq!(verdict.file_name.len(), 128, "{name}");
        }
        if name.contains("fake_extension") {
            assert_eq!(display_file_name(&input.name), "a".repeat(120), "{name}");
        }
        if name.contains("over_scan_limit") || name.contains("long_comment") {
            assert!(input.body.len() > MAX_INPUT_BYTES, "{name} widens its body");
        }
        if name.contains("over_scan_limit") {
            let record = &input.body[input.body.len() - 22..];
            let size = u32::from_le_bytes(record[12..16].try_into().expect("4 bytes"));
            assert!(
                record.starts_with(b"PK\x05\x06") && size > 256 * 1024,
                "{name} ends in a record naming an over-limit directory"
            );
        }
        if let Some((_, count)) = reads.iter().find(|(p, _)| name.starts_with(p)) {
            assert_eq!(sniff_reads(&input.body).len(), *count, "{name}");
        }
        let stop_phase = [
            ("_in_head", 0),
            ("_in_tail", 1),
            ("_at_trailer", 1),
            ("_in_directory", 2),
        ]
        .iter()
        .find(|(marker, _)| name.contains(marker))
        .map(|(_, phase)| *phase);
        if let Some(phase) = stop_phase {
            let (stopped, attempted) = sniff_stopping(&input);
            assert_eq!(stopped, None, "{name} stops before a verdict");
            // Walk the whole-body reads in order: each one the stopped run
            // began (asked for at the same offset and length) is a phase it
            // reached.
            let mut reached = None;
            let mut from = 0;
            for (index, request) in sniff_reads(&input.body).iter().enumerate() {
                let Some(at) = attempted[from..].iter().position(|r| r == request) else {
                    break;
                };
                reached = Some(index);
                from += at + 1;
            }
            assert_eq!(reached, Some(phase), "{name} stops in read {phase}");
        }
    }
}

/// Pins the branch each seed reaches. Seed 20 opening also proves the
/// harness's HPKE info matches the receiver's: a wrong byte there would make
/// every harness-sealed envelope fail as `NotAddressed`.
#[test]
fn pq_welcome_corpus_replays_and_seeds_reach_their_branches() {
    use Outcome::{Malformed, NotAddressed, Opened, SealRefused, WrapKeyAdmitted, WrapKeyRejected};

    let report = replay_corpus(TargetId::PqWelcome, &corpus_root())
        .expect("pq_welcome corpus replay succeeds");
    assert_eq!(
        report.status, "ok",
        "unexpected failure: {:?}",
        report.failure
    );
    let expected: &[(&str, Outcome)] = &[
        ("01_wrap_key_canonical.bin", WrapKeyAdmitted),
        ("02_wrap_key_trailing_byte.bin", WrapKeyRejected),
        ("03_wrap_key_unknown_kem.bin", WrapKeyRejected),
        ("04_wrap_key_short_public_key.bin", WrapKeyRejected),
        ("05_wrap_key_noncanonical_length.bin", WrapKeyRejected),
        ("06_wrap_key_truncated_kem.bin", WrapKeyRejected),
        ("07_wrap_key_low_order_x25519.bin", WrapKeyRejected),
        ("08_wrap_key_coefficient_over_q.bin", WrapKeyRejected),
        ("09_wrap_key_empty_public_key.bin", WrapKeyRejected),
        ("10_framed_key_unmutated.bin", WrapKeyAdmitted),
        ("11_framed_key_coefficient_over_q.bin", WrapKeyRejected),
        ("12_framed_key_rho_flip.bin", WrapKeyAdmitted),
        ("13_framed_key_x25519_zeroed.bin", WrapKeyRejected),
        ("14_rumor_base64_garbage.bin", Malformed),
        ("15_rumor_tagged.bin", Malformed),
        ("16_rumor_header_truncated_envelope.bin", Malformed),
        ("17_rumor_header_min_length_envelope.bin", NotAddressed),
        ("18_rumor_not_base64.bin", Malformed),
        ("19_rumor_unknown_version.bin", Malformed),
        ("20_sealed_published_welcome.bin", Opened),
        ("21_sealed_reinit_welcome_with_tree.bin", Opened),
        ("22_sealed_expired_key.bin", NotAddressed),
        ("23_sealed_unretained_key.bin", NotAddressed),
        ("24_sealed_unframed_short_plaintext.bin", Malformed),
        ("25_sealed_nonzero_padding.bin", Malformed),
        ("26_sealed_trailing_payload_bytes.bin", Malformed),
        ("27_sealed_bad_tree_flag.bin", Malformed),
        ("28_sealed_zero_length_welcome.bin", Malformed),
        ("29_sealed_tree_bad_version.bin", Malformed),
        ("30_sealed_welcome_length_past_end.bin", Malformed),
        ("31_round_trip_published.bin", Opened),
        ("32_round_trip_reinit_with_tree.bin", Opened),
        ("33_round_trip_expired_key.bin", NotAddressed),
        ("34_round_trip_unretained_key.bin", NotAddressed),
        ("35_round_trip_tree_bad_version.bin", SealRefused),
        ("36_round_trip_tree_blob_too_small.bin", SealRefused),
        ("37_sealed_expired_key_short_envelope.bin", Malformed),
        ("38_sealed_unretained_key_short_envelope.bin", Malformed),
    ];
    let seeds = seed_files("pq_welcome");
    assert_eq!(
        seeds
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        expected.iter().map(|(name, _)| *name).collect::<Vec<_>>(),
        "every seed has a pinned outcome"
    );
    assert_eq!(report.corpus_seeds, expected.len());
    for ((name, bytes), (_, outcome)) in seeds.iter().zip(expected) {
        assert_eq!(pq_welcome_outcome(bytes), *outcome, "{name}");
    }
}

#[test]
fn marmot_pairing_corpus_replays_and_seeds_reach_their_branches() {
    use PairingOutcome::{
        Admitted, Malformed, StructuredChecked, TooLarge, UnknownKind, UnsupportedVersion,
    };

    let report = replay_corpus(TargetId::MarmotPairing, &corpus_root())
        .expect("marmot_pairing corpus replay succeeds");
    assert_eq!(
        report.status, "ok",
        "unexpected failure: {:?}",
        report.failure
    );
    let expected: &[(&str, PairingOutcome)] = &[
        ("01_request_valid.bin", Admitted),
        ("02_answer_valid.bin", Admitted),
        ("03_reveal_valid.bin", Admitted),
        ("04_confirm_new_device_valid.bin", Admitted),
        ("05_confirm_existing_pq_mldsa44_valid.bin", Admitted),
        ("06_cancel_known_reason_valid.bin", Admitted),
        ("07_cancel_other_reason_valid.bin", Admitted),
        ("08_unknown_kind_451.bin", UnknownKind),
        ("09_unknown_kind_457.bin", UnknownKind),
        ("10_unsupported_version_v2.bin", UnsupportedVersion),
        ("11_malformed_uppercase_hex.bin", Malformed),
        ("12_malformed_extra_field.bin", Malformed),
        ("13_malformed_confirm_null_group.bin", Malformed),
        ("14_oversize_content_over_10kib.bin", TooLarge),
        ("15_structured_confirm_pq.bin", StructuredChecked),
        ("16_structured_cancel_other.bin", StructuredChecked),
    ];
    let seeds = seed_files("marmot_pairing");
    let regressions = std::fs::read_dir(corpus_root().join("marmot_pairing/regressions"))
        .map_or(0, Iterator::count);
    assert!(
        regressions >= 1,
        "expected CancelReason::Other regression input"
    );
    assert_eq!(
        seeds
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        expected.iter().map(|(name, _)| *name).collect::<Vec<_>>(),
        "every marmot_pairing seed has a pinned outcome"
    );
    assert_eq!(report.corpus_seeds, expected.len() + regressions);
    for ((name, bytes), (_, outcome)) in seeds.iter().zip(expected) {
        assert_eq!(marmot_pairing_outcome(bytes), *outcome, "{name}");
    }
    assert_eq!(
        marmot_pairing_outcome(include_bytes!(
            "../corpus/marmot_pairing/regressions/other_reason_colliding_with_known.bin"
        )),
        StructuredChecked
    );
}

#[test]
fn app_components_corpus_replays_and_seeds_reach_their_branches() {
    use AppComponentsOutcome::{Admitted, Rejected};

    let report = replay_corpus(TargetId::AppComponents, &corpus_root())
        .expect("app_components corpus replay succeeds");
    assert_eq!(
        report.status, "ok",
        "unexpected failure: {:?}",
        report.failure
    );
    let expected: &[(&str, AppComponentsOutcome)] = &[
        ("01_roster_valid.bin", Admitted),
        ("02_roster_trailing_byte.bin", Rejected),
        ("03_roster_update_valid.bin", Admitted),
        ("04_roster_update_empty.bin", Rejected),
        ("05_device_tag_valid.bin", Admitted),
        ("06_device_tag_truncated.bin", Rejected),
        ("07_device_tag_content_pq_valid.bin", Admitted),
        ("08_device_tag_content_oversized.bin", Rejected),
        ("09_reinit_origin_valid.bin", Admitted),
        ("10_reinit_origin_reserved_type0.bin", Rejected),
        ("11_reinit_leaf_proof_valid.bin", Admitted),
        ("12_reinit_leaf_proof_wrong_type.bin", Rejected),
        ("13_reinit_leaf_proof_content_valid.bin", Admitted),
        ("14_reinit_leaf_proof_content_trailing.bin", Rejected),
        ("15_auth_proof_valid.bin", Admitted),
        ("16_auth_proof_zero_timestamp.bin", Rejected),
        ("17_account_proof_v3_valid.bin", Admitted),
        ("18_account_proof_v3_short.bin", Rejected),
        ("19_account_proof_v3_tbs_pq_valid.bin", Admitted),
        ("20_account_proof_v3_tbs_noncanonical_varint.bin", Rejected),
        ("21_leaf_instance_binary_valid.bin", Admitted),
        ("22_leaf_instance_binary_all_zero.bin", Rejected),
        ("23_leaf_instance_hex_valid.bin", Admitted),
        ("24_leaf_instance_hex_uppercase.bin", Rejected),
        ("25_reinit_kind462_valid.bin", Admitted),
        ("26_reinit_kind462_noncanonical_ws.bin", Rejected),
        ("27_reinit_kind463_binary_valid.bin", Admitted),
        ("28_reinit_kind463_binary_nonzero_padding.bin", Rejected),
        ("29_reinit_kind463_base64_valid.bin", Admitted),
        ("30_reinit_kind463_framed_bad_version.bin", Rejected),
    ];
    let seeds = seed_files("app_components");
    assert_eq!(
        seeds
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        expected.iter().map(|(name, _)| *name).collect::<Vec<_>>(),
        "every app_components seed has a pinned outcome"
    );
    assert_eq!(report.corpus_seeds, expected.len());
    for ((name, bytes), (_, outcome)) in seeds.iter().zip(expected) {
        assert_eq!(app_components_outcome(bytes), *outcome, "{name}");
    }
}

#[test]
fn pq_app_wire_corpus_replays_and_seeds_reach_their_branches() {
    use PqAppWireOutcome::{Admitted, PushV2EngineChecked, Rejected, StructuredChecked};

    let report = replay_corpus(TargetId::PqAppWire, &corpus_root())
        .expect("pq_app_wire corpus replay succeeds");
    assert_eq!(
        report.status, "ok",
        "unexpected failure: {:?}",
        report.failure
    );
    let expected: &[(&str, PqAppWireOutcome)] = &[
        ("01_push_repair_ask_v2_valid.bin", Admitted),
        ("02_push_repair_ask_v2_wrong_version.bin", Rejected),
        ("03_encrypted_token_v2_header_exact.bin", Admitted),
        ("04_encrypted_token_v2_header_short.bin", Rejected),
        ("05_push_gossip_v2_update_valid.bin", Admitted),
        ("06_push_gossip_v2_list_valid.bin", Admitted),
        ("07_push_gossip_v2_removal_valid.bin", Admitted),
        ("08_push_gossip_v2_invalid_kind.bin", Rejected),
        ("09_push_gossip_v2_bad_version.bin", Rejected),
        ("10_push_trigger_v2_valid_chunks.bin", Admitted),
        ("11_push_trigger_v2_bad_tags.bin", Rejected),
        ("12_push_trigger_v2_bad_kind.bin", Rejected),
        ("13_push_trigger_v2_truncated_b64.bin", Rejected),
        (
            "14_push_v2_engine_classical_ed25519.bin",
            PushV2EngineChecked,
        ),
        ("15_push_v2_engine_pq_mldsa44.bin", PushV2EngineChecked),
        ("16_kind478_pq_seed_valid.bin", Admitted),
        ("17_kind478_pq_seed_uppercase_hex.bin", Rejected),
        ("18_kind478_pq_seed_extra_field.bin", Rejected),
        ("19_history_delivery_inline_pq_valid.bin", Admitted),
        ("20_history_delivery_blossom_valid.bin", Admitted),
        ("21_history_delivery_noncanonical_ws.bin", Rejected),
        ("22_history_delivery_both_inline_and_blossom.bin", Rejected),
        ("23_structured_kind478_roundtrip.bin", StructuredChecked),
        (
            "24_structured_history_delivery_pq_inline.bin",
            StructuredChecked,
        ),
    ];
    let seeds = seed_files("pq_app_wire");
    assert_eq!(
        seeds
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        expected.iter().map(|(name, _)| *name).collect::<Vec<_>>(),
        "every pq_app_wire seed has a pinned outcome"
    );
    assert_eq!(report.corpus_seeds, expected.len());
    for ((name, bytes), (_, outcome)) in seeds.iter().zip(expected) {
        assert_eq!(pq_app_wire_outcome(bytes), *outcome, "{name}");
    }
}

#[test]
fn corpora_and_minimizer_enforce_bounds_and_privacy_checks() {
    let checked = check_corpus_path(&corpus_root()).expect("checked-in corpora pass privacy check");
    assert!(
        checked >= 15,
        "expected all checked-in seeds and regressions"
    );
    let fixtures_checked =
        check_fixture_path(&fixtures_root()).expect("checked-in fixtures pass privacy check");
    assert!(
        fixtures_checked >= 4,
        "expected checked-in classical and PQ bob.sql and manifest.json fixtures"
    );

    assert!(check_corpus_bytes(&vec![0_u8; MAX_INPUT_BYTES + 1]).is_err());
    assert!(check_corpus_bytes(b"nsec1syntheticmarker").is_err());
    assert!(check_corpus_bytes(b"https://production.relay.org/blob").is_err());
    assert!(check_corpus_bytes(b"wss://relay.example/group").is_ok());

    let bad_report = serde_json::json!({
        "schema_version": 1,
        "mode": "fuzz",
        "target": "nostr_peeler",
        "unexpected_payload": "secret",
    })
    .to_string();
    assert!(check_report_json(&bad_report).is_err());

    // Minimizer contract: shrinks a redundant payload to the minimal failing bytes.
    let bloated = b"prefix-padding-BADA-suffix-padding";
    let min = minimize_bytes(bloated, DEFAULT_MINIMIZE_MAX_EVALS, |candidate| {
        candidate.windows(4).any(|w| w == b"BADA")
    });
    assert_eq!(min, b"BADA");
}

#[test]
fn privacy_check_scans_markdown_and_hidden_files_under_corpus() {
    for rel_name in ["notes.md", ".hidden-marker"] {
        let dir = tempfile::Builder::new()
            .prefix("marmot-fuzz-corpus-scan-")
            .tempdir()
            .expect("create corpus tempdir");
        let file = dir.path().join(rel_name);
        std::fs::write(&file, b"synthetic marker nsec1leaked").expect("write test corpus file");
        let errs = check_corpus_path(dir.path())
            .expect_err("privacy check must scan markdown and hidden files under corpus root");
        assert!(
            errs.iter().any(|msg| msg.contains("nsec1")),
            "expected sensitive marker violation for {rel_name}, got: {errs:?}"
        );
    }
}

#[test]
fn report_privacy_check_enforces_schema_types_and_value_constraints() {
    let valid_ok = serde_json::json!({
        "schema_version": 1,
        "mode": "fuzz",
        "target": "nostr_peeler",
        "engine_version": "0.21.0-dev",
        "seed": 1476,
        "workers": 2,
        "corpus_seeds": 4,
        "iterations": 100,
        "elapsed_ms": 250,
        "status": "ok",
    })
    .to_string();
    assert!(check_report_json(&valid_ok).is_ok());

    let valid_sha = "a".repeat(64);
    let valid_failed = serde_json::json!({
        "schema_version": 1,
        "mode": "fuzz",
        "target": "mls_ingest",
        "engine_version": "0.21.0-dev",
        "seed": 1476,
        "workers": 2,
        "corpus_seeds": 4,
        "iterations": 10,
        "elapsed_ms": 50,
        "status": "failed",
        "failure": {
            "input_sha256": valid_sha,
            "input_len": 12,
            "error_class": "panic_runtime",
        },
    })
    .to_string();
    assert!(check_report_json(&valid_failed).is_ok());

    let string_failure = serde_json::json!({
        "schema_version": 1,
        "mode": "fuzz",
        "target": "nostr_peeler",
        "engine_version": "0.21.0-dev",
        "seed": 1476,
        "workers": 2,
        "corpus_seeds": 4,
        "iterations": 100,
        "elapsed_ms": 250,
        "status": "ok",
        "failure": "free-form text",
    })
    .to_string();
    assert!(check_report_json(&string_failure).is_err());

    let freeform_target = serde_json::json!({
        "schema_version": 1,
        "mode": "fuzz",
        "target": "free-form text",
        "engine_version": "0.21.0-dev",
        "seed": 1476,
        "workers": 2,
        "corpus_seeds": 4,
        "iterations": 100,
        "elapsed_ms": 250,
        "status": "ok",
    })
    .to_string();
    assert!(check_report_json(&freeform_target).is_err());

    let bad_error_class = serde_json::json!({
        "schema_version": 1,
        "mode": "fuzz",
        "target": "mls_ingest",
        "engine_version": "0.21.0-dev",
        "seed": 1476,
        "workers": 2,
        "corpus_seeds": 4,
        "iterations": 10,
        "elapsed_ms": 50,
        "status": "failed",
        "failure": {
            "input_sha256": valid_sha,
            "input_len": 12,
            "error_class": "free-form panic message",
        },
    })
    .to_string();
    assert!(check_report_json(&bad_error_class).is_err());

    let failed_without_failure = serde_json::json!({
        "schema_version": 1,
        "mode": "replay",
        "target": "mls_ingest",
        "engine_version": "0.21.0-dev",
        "seed": 0,
        "workers": 1,
        "corpus_seeds": 4,
        "iterations": 4,
        "elapsed_ms": 5,
        "status": "failed",
    })
    .to_string();
    assert!(check_report_json(&failed_without_failure).is_err());
}

#[test]
fn minimize_bytes_bounded_respects_zero_eval_and_expired_deadline_before_baseline() {
    let mut zero_eval_calls = 0_usize;
    let out = minimize_bytes_bounded(b"abcdef", 0, None, |_| {
        zero_eval_calls += 1;
        true
    });
    assert_eq!(zero_eval_calls, 0);
    assert_eq!(out, b"abcdef");

    let expired = Some(Instant::now() - Duration::from_secs(1));
    let mut expired_calls = 0_usize;
    let out_expired = minimize_bytes_bounded(b"abcdef", 64, expired, |_| {
        expired_calls += 1;
        true
    });
    assert_eq!(expired_calls, 0);
    assert_eq!(out_expired, b"abcdef");
}

#[test]
fn privacy_and_replay_reject_oversized_corpus_file_with_bounded_read() {
    let dir = tempfile::Builder::new()
        .prefix("marmot-fuzz-oversized-read-")
        .tempdir()
        .expect("create corpus tempdir");
    let seeds_dir = dir.path().join("nostr_peeler").join("seeds");
    std::fs::create_dir_all(&seeds_dir).expect("create seeds dir");

    let mut payload = vec![b'A'; MAX_INPUT_BYTES + 4096];
    let marker = b"nsec1syntheticmarker";
    payload[MAX_INPUT_BYTES..MAX_INPUT_BYTES + marker.len()].copy_from_slice(marker);
    std::fs::write(seeds_dir.join("oversized.bin"), &payload).expect("write oversized corpus file");

    let privacy_errs =
        check_corpus_path(dir.path()).expect_err("oversized corpus file must fail privacy check");
    assert_eq!(privacy_errs.len(), 1, "unexpected errors: {privacy_errs:?}");
    assert!(
        privacy_errs[0].contains("MAX_INPUT_BYTES"),
        "expected MAX_INPUT_BYTES error, got: {:?}",
        privacy_errs
    );
    assert!(
        !privacy_errs.iter().any(|msg| msg.contains("nsec1")),
        "bounded read should stop before scanning past MAX_INPUT_BYTES: {privacy_errs:?}"
    );

    let replay_err = replay_corpus(TargetId::NostrPeeler, dir.path())
        .expect_err("oversized corpus seed must fail replay");
    assert!(
        replay_err.contains("MAX_INPUT_BYTES"),
        "expected MAX_INPUT_BYTES replay error, got: {replay_err}"
    );
}
