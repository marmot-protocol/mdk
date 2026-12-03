//! Corpus replay and contract regression suite for `marmot-fuzz`.
//!
//! Runs automatically in CI and `just dependents-nextest` whenever any of the
//! four fuzzed boundary crates (`transport-nostr-peeler`, `cgka-engine`,
//! `marmot-app`, `marmot-uniffi`) change.

use std::path::PathBuf;
use std::process::Command;

use cgka_traits::app_event::MarmotAppEvent;
use cgka_traits::types::GroupId;
use marmot_account::AccountHome;
use marmot_app::{MarmotApp, MarmotAppConfig, MediaAttachmentReference};
use marmot_fuzz::minimize::{DEFAULT_MINIMIZE_MAX_EVALS, minimize_bytes};
use marmot_fuzz::privacy::{
    check_corpus_bytes, check_corpus_path, check_fixture_path, check_report_json,
};
use marmot_fuzz::runner::replay_corpus;
use marmot_fuzz::targets::mls_ingest::fixture_determinism_snapshot;
use marmot_fuzz::targets::uniffi_media::{
    imeta_tag_for_reference, install_mock_keyring, offline_media_deployment, synthetic_v2_reference,
};
use marmot_fuzz::targets::{
    fuzz_marmot_media_events, fuzz_mls_ingest, fuzz_nostr_peeler, fuzz_uniffi_media,
};
use marmot_fuzz::{MAX_INPUT_BYTES, TargetId};
use marmot_uniffi::{
    CreateGroupOptionsFfi, EncryptedMediaVersionFfi, Marmot, MarmotKitError, MediaLocatorFfi,
    MessageTagFfi, parse_media_imeta_tag,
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
    assert!(report.corpus_seeds >= 4);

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
    assert!(report.corpus_seeds >= 4);

    // Exercise all four weighted MLS sub-modes explicitly (0: wire decode,
    // 12: replay/canonicalization, 15: fail-closed + group_b isolation,
    // 18: twin-engine determinism).
    for selector in [0x00_u8, 0x0c_u8, 0x0f_u8, 0x12_u8] {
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
    // and `Marmot::list_media`.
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
    let relays = vec!["wss://relay.invalid".to_owned()];

    let kit = Marmot::new(
        dir.path().to_string_lossy().into_owned(),
        relays.clone(),
        deployment.clone(),
    )
    .expect("construct offline Marmot kit");
    kit.start().await.expect("start offline kit");
    let created = kit
        .create_group_with_options(
            account.label.clone(),
            "offline-test-group".to_owned(),
            Vec::new(),
            CreateGroupOptionsFfi {
                description: None,
                initial_image: None,
                disappearing_message_secs: 0,
                initial_admins: Vec::new(),
            },
        )
        .await
        .expect("create offline solo group");
    let group_id_hex = created.group_id_hex.expect("solo group id");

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
    let mut wrong_v1 = valid_v2.clone();
    wrong_v1.version = EncryptedMediaVersionFfi::V1;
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

    kit.shutdown().await;
    drop(kit);

    // (d) Seed stored app message carrying accepted (0), rejected (1), accepted (2)
    // imeta tags and verify Marmot::list_media preserves attachment_index & metadata.
    let app = MarmotApp::try_with_relays_and_account_home_and_config(
        dir.path(),
        relays.clone(),
        AccountHome::open_with_keychain(dir.path(), deployment.keychain_service.clone())
            .expect("reopen AccountHome"),
        MarmotAppConfig::default().with_deployment(deployment.clone().into()),
    )
    .expect("open MarmotApp for synthetic message seed");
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
        },
    )
    .expect("seed mixed accepted/rejected imeta StoredAppEvent");
    app.close_storage().expect("close MarmotApp storage");
    drop(app);

    let kit = Marmot::new(
        dir.path().to_string_lossy().into_owned(),
        relays,
        deployment,
    )
    .expect("reopen Marmot kit for list_media");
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

    kit.shutdown().await;
    drop(kit);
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
        fixtures_checked >= 2,
        "expected checked-in bob.sql and manifest.json fixtures"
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
