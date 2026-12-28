//! Phase 1 verification smoke test.
//!
//! Opens a fresh Marmot kit in a tempdir, exercises the methods that don't
//! require an external relay (constructor, listAccounts, shutdown), and
//! confirms the empty case lifecycle behaves as expected.
//!
//! Full multi-device send/receive coverage lives in marmot-app's own
//! integration tests against the SDK’s local relay. The job
//! here is just to prove the FFI boundary itself is alive.

#![expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]

use std::sync::{Arc, Once};

use marmot_account::AccountHome;
use marmot_uniffi::{
    AuditLogSettingsFfi, AuditLogSourceFfi, ChatNotificationModeFfi, CreateGroupOptionsFfi,
    CursorPersistenceFfi, Marmot, MarmotKitError, MediaAttachmentReferenceFfi, MediaLocatorFfi,
    MediaUploadAttachmentRequestFfi, MediaUploadRequestFfi, MessageDraftAttachmentFfi,
    MessageTagFfi, NotificationWakeSourceFfi, PushPlatformFfi, RelayEndpointPolicyFfi,
    RelayTelemetrySettingsFfi, TimelineMessageQueryFfi, parse_media_imeta_tag,
};

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../marmot-app/tests/support/identity_reference_vectors.rs"
));

/// `Marmot::new` opens a Keychain-backed secret store, which on the real
/// targets (iOS/macOS) is always present but in headless CI (Linux Secret
/// Service, no D-Bus daemon) is not. Install an in-memory mock as the default
/// keyring store before constructing; `AccountHome` short-circuits its own
/// platform init when a default store already exists, so this exercises the
/// real constructor path on every platform without touching a real keychain.
fn install_mock_keyring() {
    static KEYRING_INIT: Once = Once::new();
    KEYRING_INIT.call_once(|| {
        if keyring_core::get_default_store().is_none() {
            let store = keyring_core::mock::Store::new().expect("create mock keyring store");
            keyring_core::set_default_store(store);
        }
    });
}

fn open_kit(tmp: &tempfile::TempDir) -> Arc<Marmot> {
    Marmot::new(
        tmp.path().to_string_lossy().into_owned(),
        vec!["wss://relay.invalid.test".to_string()],
        marmot_uniffi::marmot_deployment_white_noise(),
    )
    .expect("open marmot kit")
}

fn fresh_kit() -> (tempfile::TempDir, Arc<Marmot>) {
    install_mock_keyring();
    let tmp = tempfile::tempdir().expect("tempdir");
    let kit = open_kit(&tmp);
    (tmp, kit)
}

fn create_account(tmp: &tempfile::TempDir) -> marmot_account::AccountSummary {
    AccountHome::open_with_keychain(
        tmp.path(),
        marmot_uniffi::marmot_deployment_white_noise().keychain_service,
    )
    .expect("open account home")
    .create_nostr_account()
    .expect("create local account")
}

/// Crate-root re-exports are public API for Rust consumers. Each type
/// named here must stay importable from the root, not only through
/// `conversions`, so an additive export list change cannot drop one.
#[test]
fn crate_root_keeps_pre_existing_public_exports() {
    fn importable<T>() {}
    importable::<marmot_uniffi::RuntimeProjectionUpdateFfi>();
    importable::<marmot_uniffi::TimelineProjectionUpdateFfi>();
    importable::<marmot_uniffi::TimelineSubscriptionUpdateFfi>();
    importable::<marmot_uniffi::StickerPackFfi>();
}

#[tokio::test]
async fn empty_kit_lifecycle() {
    let (_tmp, kit) = fresh_kit();

    // Fresh kit should be openable and report no accounts.
    let accounts = kit.list_accounts().expect("list_accounts on empty kit");
    assert!(
        accounts.is_empty(),
        "expected no accounts on a brand-new root, got {:?}",
        accounts
    );

    // Shutdown must succeed even before start() — the constructor does no I/O
    // beyond opening the account-home dir, so there's nothing to tear down.
    kit.shutdown().await;
    assert!(kit.is_stopping());
    assert!(matches!(
        kit.start()
            .await
            .expect_err("start after shutdown should be refused"),
        MarmotKitError::RuntimeStopping
    ));
}

#[tokio::test]
async fn root_lease_is_typed_busy_and_outlives_shutdown_until_handle_drop() {
    install_mock_keyring();
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().to_string_lossy().into_owned();
    let relays = vec!["wss://relay.invalid.test".to_string()];
    let first = Marmot::new(
        root.clone(),
        relays.clone(),
        marmot_uniffi::marmot_deployment_white_noise(),
    )
    .expect("open first kit");

    assert!(matches!(
        Marmot::new(
            root.clone(),
            relays.clone(),
            marmot_uniffi::marmot_deployment_white_noise()
        ),
        Err(MarmotKitError::RuntimeBusy)
    ));

    // Shutdown closes active work, but the FFI object can still retain cached
    // app/storage handles. Exclusive ownership therefore follows object
    // lifetime rather than being released prematurely at shutdown return.
    first.shutdown().await;
    assert!(matches!(
        Marmot::new(
            root.clone(),
            relays.clone(),
            marmot_uniffi::marmot_deployment_white_noise()
        ),
        Err(MarmotKitError::RuntimeBusy)
    ));

    drop(first);
    let reopened = Marmot::new(root, relays, marmot_uniffi::marmot_deployment_white_noise())
        .expect("lease released after final handle drop");
    drop(reopened);
}

#[tokio::test]
async fn nip46_binding_lifecycle() {
    use marmot_uniffi::{Nip46ErrorFfi, Nip46StateFfi};

    install_mock_keyring();
    let root = tempfile::tempdir().unwrap();
    let other_root = tempfile::tempdir().unwrap();
    let open = |root: &std::path::Path| {
        Marmot::new(
            root.to_string_lossy().into_owned(),
            vec!["wss://relay.invalid.test".into()],
            marmot_uniffi::marmot_deployment_neutral(),
        )
        .unwrap()
    };
    let owner = open(root.path());
    let other = open(other_root.path());
    let session = owner
        .clone()
        .nip46_new(
            serde_json::json!({"relays":["wss://relay.invalid.test"],"name":"Binding permissions"})
                .to_string(),
        )
        .unwrap();
    assert_eq!(session.status().state, Nip46StateFfi::PermissionApproval);
    assert_eq!(
        session.uri(),
        Err(Nip46ErrorFfi::PermissionApprovalRequired)
    );
    let required = session.permissions();
    assert_eq!(
        session
            .approve_permissions(required.version, required.grants.clone())
            .await,
        Err(Nip46ErrorFfi::PermissionApprovalRequired)
    );
    let reviewed = session.review_permissions();
    let mut changed = reviewed.grants.clone();
    changed.push("sign_event:1".into());
    assert_eq!(
        session.approve_permissions(reviewed.version, changed).await,
        Err(Nip46ErrorFfi::PermissionApprovalRequired)
    );
    session
        .approve_permissions(reviewed.version, reviewed.grants)
        .await
        .unwrap();
    assert!(session.uri().unwrap().starts_with("nostrconnect://"));
    assert!(matches!(
        other
            .clone()
            .nip46_register("unknown".into(), session.clone())
            .await,
        Err(MarmotKitError::ExternalSignerMismatch)
    ));
    assert!(matches!(
        other
            .clone()
            .nip46_login(session.clone(), vec![], vec![], vec![], false)
            .await,
        Err(MarmotKitError::ExternalSignerMismatch)
    ));
    assert_eq!(
        session.cancel_request("stale".into()),
        Err(Nip46ErrorFfi::RequestNotFound)
    );
    assert_eq!(
        session.complete_auth("stale".into()),
        Err(Nip46ErrorFfi::RequestNotFound)
    );
    let generation = session.status().generation;
    session.disconnect();
    assert_eq!(session.status().state, Nip46StateFfi::Disconnected);
    assert!(session.status().generation > generation);
    session.cancel();
    assert_eq!(session.status().state, Nip46StateFfi::Cancelled);
    assert_eq!(session.connect().await, Err(Nip46ErrorFfi::Cancelled));
    owner.shutdown_and_close().await.unwrap();
    other.shutdown_and_close().await.unwrap();
}

async fn wait_until<T>(mut poll: impl FnMut() -> Option<T>, what: &str) -> T {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            if let Some(value) = poll() {
                return value;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect(what)
}

/// A Kotlin caller can cancel `shutdownAndClose()` after its first poll,
/// before a runtime worker starts the work. Terminal close must still run and
/// release the root.
#[tokio::test]
async fn shutdown_and_close_survives_a_call_dropped_before_its_task_runs() {
    install_mock_keyring();
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().to_string_lossy().into_owned();
    let relays = vec!["wss://relay.invalid.test".to_string()];
    let kit = Marmot::new(
        root.clone(),
        relays.clone(),
        marmot_uniffi::marmot_deployment_white_noise(),
    )
    .expect("open kit");

    // On this current-thread runtime the spawned work cannot start before the drop.
    let mut call = Box::pin(kit.__ffi_shutdown_and_close());
    assert!(futures::poll!(&mut call).is_pending());
    drop(call);

    wait_until(
        || kit.storage_is_closed().then_some(()),
        "terminal close runs after the call is dropped",
    )
    .await;
    let reopened = Marmot::new(root, relays, marmot_uniffi::marmot_deployment_white_noise())
        .expect("closing released the root lease");
    drop(reopened);
}

fn fresh_kit_with_account() -> (
    tempfile::TempDir,
    Arc<Marmot>,
    marmot_account::AccountSummary,
) {
    let (tmp, kit) = fresh_kit();
    let account = create_account(&tmp);
    (tmp, kit, account)
}

#[tokio::test]
async fn remove_account_updates_list_accounts() {
    let (_tmp, kit, account) = fresh_kit_with_account();
    assert_eq!(kit.list_accounts().expect("list accounts").len(), 1);

    kit.remove_account(account.label.clone())
        .await
        .expect("remove account");

    assert!(
        kit.list_accounts()
            .expect("list accounts after removal")
            .is_empty()
    );
    assert!(matches!(
        kit.remove_account(account.label)
            .await
            .expect_err("removed account should be unknown"),
        MarmotKitError::UnknownAccount { .. }
    ));
}

#[tokio::test]
async fn account_unread_summary_reports_local_accounts_without_session_load() {
    // mdk#461: the account-switcher badge query must work for accounts
    // that have never been started/loaded. A fresh local account with no
    // messages reports zero unread, and the call does not require start().
    let (tmp, kit) = fresh_kit();

    // Empty kit: no accounts, so no unread entries.
    assert!(
        kit.account_unread_summary()
            .expect("unread summary on empty kit")
            .is_empty()
    );

    let account = create_account(&tmp);

    // The account is not running (no start()/reconcile()), yet it is reported
    // with a zero unread count read from its on-disk projection.
    let summary = kit
        .account_unread_summary()
        .expect("unread summary with one account");
    assert_eq!(summary.len(), 1);
    let entry = &summary[0];
    assert_eq!(entry.account_id_hex, account.account_id_hex);
    assert_eq!(entry.unread_count, 0);
    assert_eq!(entry.unread_conversations, 0);
    assert_eq!(entry.attention_only_conversations, 0);
    assert!(!entry.has_unread);
}

#[tokio::test]
async fn login_existing_identity_returns_duplicate_identity_error() {
    install_mock_keyring();
    let tmp = tempfile::tempdir().expect("tempdir");
    let nsec = "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99";
    let existing = AccountHome::open(tmp.path())
        .import_nostr_account(nsec)
        .expect("seed existing account");
    let kit = open_kit(&tmp);

    assert!(matches!(
        kit.login(nsec.to_string(), Vec::new(), Vec::new(), Vec::new(), false)
            .await
            .expect_err("duplicate login should fail"),
        MarmotKitError::DuplicateIdentity { account } if account == existing.account_id_hex
    ));
}

#[test]
fn display_name_is_none_for_unknown_account() {
    let (_tmp, kit) = fresh_kit();

    // A hex string that doesn't match any known account should produce None.
    let name =
        kit.display_name("0000000000000000000000000000000000000000000000000000000000000000".into());
    assert!(
        name.is_none(),
        "expected None for unknown account, got {:?}",
        name
    );
}

#[test]
fn normalize_member_ref_accepts_profile_and_nostr_forms() {
    let (_tmp, kit) = fresh_kit();
    for case in cases() {
        match case.ffi_account_id_hex {
            Some(expected) => {
                let normalized = kit
                    .normalize_member_ref(case.reference.clone())
                    .unwrap_or_else(|_| panic!("case {} should normalize", case.name));
                assert_eq!(normalized.member_ref, expected, "case {}", case.name);
                assert_eq!(normalized.account_id_hex, expected, "case {}", case.name);
                assert_eq!(normalized.npub, NPUB, "case {}", case.name);
                assert_eq!(
                    kit.account_id_hex(case.reference).as_deref(),
                    Some(expected),
                    "case {}",
                    case.name
                );
            }
            None => {
                assert!(
                    matches!(
                        kit.normalize_member_ref(case.reference.clone()),
                        Err(MarmotKitError::InvalidIdentity { .. })
                    ),
                    "case {} should reject",
                    case.name
                );
                assert_eq!(
                    kit.account_id_hex(case.reference),
                    None,
                    "case {}",
                    case.name
                );
            }
        }
    }
    assert_eq!(
        kit.default_profile_pseudonym(ACCOUNT_ID.to_owned()),
        "Loyal Crane"
    );
    assert_eq!(
        kit.default_profile_pseudonym(ACCOUNT_ID.to_owned()),
        marmot_app::default_profile_pseudonym(ACCOUNT_ID)
    );
    let random = kit.random_profile_pseudonym();
    let (adjective, noun) = random.split_once(' ').expect("adjective noun");
    assert!(!noun.contains(' '));
    assert!(
        adjective
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_uppercase())
    );
    assert!(
        noun.chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_uppercase())
    );
    assert!(adjective.chars().skip(1).all(|ch| ch.is_ascii_lowercase()));
    assert!(noun.chars().skip(1).all(|ch| ch.is_ascii_lowercase()));
}

#[tokio::test]
async fn create_group_rejects_invalid_membership_inputs() {
    install_mock_keyring();
    let tmp = tempfile::tempdir().expect("tempdir");
    let account = create_account(&tmp);
    let kit = open_kit(&tmp);
    kit.start().await.expect("start marmot kit");

    let error = kit
        .create_group(
            account.label.clone(),
            "invalid member".into(),
            vec!["not-a-member-ref".into()],
            None,
        )
        .await
        .expect_err("malformed member reference should fail");

    assert!(
        matches!(error, MarmotKitError::InvalidIdentity { .. }),
        "malformed member reference must remain invalid input, got {error:?}"
    );
    assert_ne!(account.account_id_hex, ACCOUNT_ID);
    let error = kit
        .create_group_with_options(
            account.label.clone(),
            "invalid founding admin".into(),
            Vec::new(),
            CreateGroupOptionsFfi {
                description: None,
                initial_image: None,
                disappearing_message_secs: 0,
                initial_admins: vec![ACCOUNT_ID.to_owned()],
            },
        )
        .await
        .expect_err("a founding admin must be a member");

    assert!(matches!(
        error,
        MarmotKitError::Runtime { details }
            if details == marmot_app::AppError::GroupCreateAdminNotMember.to_string()
    ));
    let group = kit
        .create_group_with_options(
            account.label,
            "explicit creator admin".into(),
            Vec::new(),
            CreateGroupOptionsFfi {
                description: None,
                initial_image: None,
                disappearing_message_secs: 0,
                initial_admins: vec![account.account_id_hex],
            },
        )
        .await
        .expect("the creator may appear in initial admins");
    assert!(group.group_id_hex.is_some());
    kit.shutdown().await;
}

#[tokio::test]
async fn member_key_package_prewarm_binding_is_public_and_requires_a_known_account() {
    let (_tmp, kit) = fresh_kit();

    let error = kit
        .prewarm_group_member_key_packages("alice".into(), Vec::new())
        .await
        .expect_err("a missing account cannot prewarm group composition");
    assert!(matches!(error, MarmotKitError::UnknownAccount { .. }));
}

#[tokio::test]
async fn delete_group_local_binding_is_public_and_validates_group_hex() {
    let (_tmp, kit) = fresh_kit();

    let error = kit
        .delete_group_local("alice".into(), "not-hex".into())
        .await
        .expect_err("invalid group hex should fail before local delete");
    assert!(matches!(error, MarmotKitError::InvalidHex { .. }));
}

#[tokio::test]
async fn leave_group_binding_is_public_and_validates_group_hex() {
    let (_tmp, kit) = fresh_kit();

    // Group-hex validation runs before the account lookup, so a malformed id
    // never reaches the runtime.
    let error = kit
        .leave_group("alice".into(), "not-hex".into())
        .await
        .expect_err("invalid group hex should fail before the leave");
    assert!(matches!(error, MarmotKitError::InvalidHex { .. }));

    let error = kit
        .leave_group("alice".into(), "11".repeat(16))
        .await
        .expect_err("a missing account cannot leave a group");
    assert!(matches!(error, MarmotKitError::UnknownAccount { .. }));
}

#[tokio::test]
async fn group_image_binding_methods_are_public_and_validate_inputs() {
    let (_tmp, kit) = fresh_kit();

    let empty_upload = kit
        .update_group_image(
            "alice".into(),
            "not-hex".into(),
            Vec::new(),
            "image/png".into(),
        )
        .await
        .expect_err("empty image bytes should use the explicit clear method");
    assert!(matches!(
        empty_upload,
        MarmotKitError::InvalidMediaReference { details }
            if details == "group image cannot be empty; use clear_group_image to remove it"
    ));

    let upload_error = kit
        .update_group_image(
            "alice".into(),
            "not-hex".into(),
            vec![0x89, b'P', b'N', b'G'],
            "image/png".into(),
        )
        .await
        .expect_err("invalid group hex should fail before upload");
    assert!(matches!(upload_error, MarmotKitError::InvalidHex { .. }));

    let clear_error = kit
        .clear_group_image("alice".into(), "not-hex".into())
        .await
        .expect_err("invalid group hex should fail before clear");
    assert!(matches!(clear_error, MarmotKitError::InvalidHex { .. }));
}

#[tokio::test]
async fn profile_image_upload_binding_is_public_and_requires_a_known_account() {
    let (_tmp, kit) = fresh_kit();

    let error = kit
        .upload_profile_image(
            "missing-account".into(),
            vec![
                137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0,
                1, 8, 6, 0, 0, 0, 31, 21, 196, 137, 0, 0, 0, 13, 73, 68, 65, 84, 120, 156, 99, 96,
                96, 96, 248, 15, 0, 1, 4, 1, 0, 95, 229, 195, 75, 0, 0, 0, 0, 73, 69, 78, 68, 174,
                66, 96, 130,
            ],
            "image/png".into(),
            None,
        )
        .await
        .expect_err("profile image upload must resolve the signing account");
    assert!(
        matches!(error, MarmotKitError::UnknownAccount { account_ref } if account_ref == "missing-account")
    );
}

#[tokio::test]
async fn profile_image_download_binding_maps_invalid_url_to_typed_error() {
    let (_tmp, kit, account) = fresh_kit_with_account();

    let error = kit
        .download_profile_image(
            account.label,
            "cd".repeat(32),
            "https://127.0.0.1/avatar.png".into(),
            1024,
        )
        .await
        .expect_err("loopback profile URL must fail before dial");
    assert!(
        matches!(error, MarmotKitError::InvalidMediaReference { .. }),
        "expected InvalidMediaReference, got {error:?}"
    );
}

#[tokio::test]
async fn media_binding_records_are_public_and_methods_validate_group_hex() {
    let (_tmp, kit) = fresh_kit();

    let reference = MediaAttachmentReferenceFfi {
        locators: vec![MediaLocatorFfi {
            kind: "blossom-v1".into(),
            value: "https://blossom.example/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
        }],
        ciphertext_sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
        plaintext_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        nonce_hex: "bbbbbbbbbbbbbbbbbbbbbbbb".into(),
        file_name: "note.txt".into(),
        media_type: "text/plain".into(),
        version: marmot_uniffi::EncryptedMediaVersionFfi::V1,
        source_epoch: 0,
        source_epoch_identity: None,
        dim: None,
        thumbhash: None,
        display_name: String::new(),
    };
    let request = MediaUploadRequestFfi {
        message_tags: Vec::new(),
        attachments: vec![MediaUploadAttachmentRequestFfi {
            file_name: "note.txt".into(),
            media_type: "text/plain".into(),
            plaintext: b"note".to_vec(),
            dim: None,
            thumbhash: None,
        }],
        caption: Some("caption".into()),
        send: true,
        blossom_server: Some("https://blossom.primal.net".into()),
    };

    let send_error = kit
        .send_media_attachments(
            "alice".into(),
            "not-hex".into(),
            vec![reference.clone()],
            None,
        )
        .await
        .expect_err("invalid group hex should fail before sending");
    assert!(matches!(send_error, MarmotKitError::InvalidHex { .. }));

    let singular_send_error = kit
        .send_media_reference("alice".into(), "not-hex".into(), reference.clone(), None)
        .await
        .expect_err("singular compatibility helper should validate group hex");
    assert!(matches!(
        singular_send_error,
        MarmotKitError::InvalidHex { .. }
    ));

    let build_error = kit
        .build_media_imeta_tag("alice".into(), "not-hex".into(), reference.clone())
        .await
        .expect_err("optimistic tag builder should validate group hex");
    assert!(matches!(build_error, MarmotKitError::InvalidHex { .. }));

    let upload_error = kit
        .upload_media("alice".into(), "not-hex".into(), request)
        .await
        .expect_err("invalid group hex should fail before upload");
    assert!(matches!(upload_error, MarmotKitError::InvalidHex { .. }));

    let tag = MessageTagFfi {
        values: vec![
            "imeta".into(),
            "v encrypted-media-v1".into(),
            format!(
                "locator blossom-v1 https://blossom.example/{}",
                "01".repeat(32)
            ),
            format!("ciphertext_sha256 {}", "01".repeat(32)),
            format!("plaintext_sha256 {}", "02".repeat(32)),
            format!("nonce {}", "03".repeat(12)),
            "m text/plain".into(),
            "filename note.txt".into(),
        ],
    };
    let parsed = parse_media_imeta_tag(tag.clone(), 7).expect("valid V1 tag");
    assert_eq!(parsed.version, marmot_uniffi::EncryptedMediaVersionFfi::V1);
    assert_eq!(parsed.source_epoch, 7);

    let mut v2 = tag;
    v2.values[1] = "v encrypted-media-v2".into();
    let parsed = parse_media_imeta_tag(v2.clone(), 8).expect("valid V2 tag");
    assert_eq!(parsed.version, marmot_uniffi::EncryptedMediaVersionFfi::V2);
    assert_eq!(parsed.source_epoch, 8);

    v2.values[6] = "m Text/Plain".into();
    let invalid = parse_media_imeta_tag(v2, 8).expect_err("noncanonical V2 type must fail");
    assert!(matches!(
        invalid,
        MarmotKitError::MediaAttachmentRejected {
            kind: marmot_uniffi::MediaAttachmentRejectionKindFfi::MalformedField,
            ..
        }
    ));
}

#[tokio::test]
async fn relay_list_binding_methods_are_public() {
    let (_tmp, kit) = fresh_kit();
    let relays = vec!["wss://relay.invalid.test".to_string()];

    assert!(matches!(kit.account_nip65_relays("missing".into()),
        Err(MarmotKitError::UnknownAccount { account_ref }) if account_ref == "missing"));
    assert!(matches!(kit.account_inbox_relays("missing".into()),
        Err(MarmotKitError::UnknownAccount { account_ref }) if account_ref == "missing"));
    assert!(
        matches!(kit.set_account_nip65_relays("missing".into(), relays.clone(), relays.clone()).await,
            Err(MarmotKitError::UnknownAccount { account_ref }) if account_ref == "missing")
    );
    assert!(
        matches!(kit.set_account_inbox_relays("missing".into(), relays.clone(), relays).await,
            Err(MarmotKitError::UnknownAccount { account_ref }) if account_ref == "missing")
    );

    assert_eq!(kit.retired_relay_hosts(), vec!["relay.nostr.band"]);
    let classifications = kit.classify_relay_endpoints(vec![
        "wss://relay.example".into(),
        "wss://relay.nostr.band".into(),
        "not a relay".into(),
        "ws://relay.example".into(),
    ]);
    assert_eq!(
        classifications
            .iter()
            .map(|result| result.policy)
            .collect::<Vec<_>>(),
        vec![
            RelayEndpointPolicyFfi::Allowed,
            RelayEndpointPolicyFfi::Retired,
            RelayEndpointPolicyFfi::Invalid,
            RelayEndpointPolicyFfi::Unsafe,
        ]
    );
}

#[tokio::test]
async fn notification_binding_methods_are_public_and_validate_missing_accounts() {
    let (_tmp, kit) = fresh_kit();

    // Use a real valid server key so the missing-account guard is the
    // intended contrast even if validation order changes in a later runtime.
    let server_pubkey = nostr::prelude::Keys::generate().public_key().to_hex();
    assert!(matches!(kit.notification_settings("missing".into()),
        Err(MarmotKitError::UnknownAccount { account_ref }) if account_ref == "missing"));
    assert!(
        matches!(kit.set_local_notifications_enabled("missing".into(), true),
        Err(MarmotKitError::UnknownAccount { account_ref }) if account_ref == "missing")
    );
    assert!(
        matches!(kit.set_native_push_enabled("missing".into(), true).await,
        Err(MarmotKitError::UnknownAccount { account_ref }) if account_ref == "missing")
    );
    assert!(matches!(kit.push_registration("missing".into()),
        Err(MarmotKitError::UnknownAccount { account_ref }) if account_ref == "missing"));
    assert!(matches!(kit.upsert_push_registration(
        "missing".into(), PushPlatformFfi::Fcm, "opaque-token".into(), server_pubkey, None,
    ).await, Err(MarmotKitError::UnknownAccount { account_ref }) if account_ref == "missing"));
    assert!(
        matches!(kit.clear_push_registration("missing".into()).await,
        Err(MarmotKitError::UnknownAccount { account_ref }) if account_ref == "missing")
    );
    assert!(
        matches!(kit.group_push_debug_info("missing".into(), "00aa".into()).await,
        Err(MarmotKitError::UnknownAccount { account_ref }) if account_ref == "missing")
    );

    let collected = kit
        .collect_notifications_after_wake(1, NotificationWakeSourceFfi::ManualCatchUp)
        .await
        .expect("empty wake collection should be valid");
    assert!(collected.notifications.is_empty());
    let _candidate_subscription = kit
        .subscribe_notifications()
        .await
        .expect("empty candidate-only notification subscription should be valid");
    let subscription = kit
        .subscribe_notification_events()
        .await
        .expect("empty ordered notification subscription should be valid");
    let catch_up_id_1 = kit
        .catch_up_accounts_with_id()
        .await
        .expect("empty catch-up should succeed");
    assert!(catch_up_id_1 >= 1);
    let event = tokio::time::timeout(std::time::Duration::from_secs(5), subscription.next_event())
        .await
        .expect("drain marker must arrive promptly")
        .expect("subscription must remain open");
    assert!(matches!(
        event,
        marmot_uniffi::NotificationSubscriptionEventFfi::DrainedThrough { catch_up_id }
            if catch_up_id == catch_up_id_1
    ));
    let catch_up_id_2 = kit
        .catch_up_accounts_with_id()
        .await
        .expect("second catch-up should succeed");
    assert!(catch_up_id_2 > catch_up_id_1);
    let event2 = tokio::time::timeout(std::time::Duration::from_secs(5), subscription.next_event())
        .await
        .expect("second drain marker must arrive promptly")
        .expect("subscription must remain open");
    assert!(matches!(
        event2,
        marmot_uniffi::NotificationSubscriptionEventFfi::DrainedThrough { catch_up_id }
            if catch_up_id == catch_up_id_2
    ));
}

#[tokio::test]
async fn frozen_cursor_persistence_constructor_opens_and_collects() {
    // Frozen's actual constructor posture suppresses diagnostics even before
    // consent. Contrast explicit Advance and the default on this same store.
    // The native cursor_persistence owner retains persisted-cursor behavior;
    // this binding keeper observes policy forwarding without replaying it.
    install_mock_keyring();
    let tmp = tempfile::tempdir().expect("tempdir");
    let kit = Marmot::new_with_cursor_persistence(
        tmp.path().to_string_lossy().into_owned(),
        vec!["wss://relay.invalid.test".to_string()],
        CursorPersistenceFfi::Frozen,
        marmot_uniffi::marmot_deployment_white_noise(),
    )
    .expect("open frozen marmot kit");
    assert_eq!(
        kit.usage_diagnostics_status().unwrap().product_analytics,
        marmot_uniffi::DiagnosticsExporterStatusFfi::Disabled
    );
    let collected = kit
        .collect_notifications_after_wake(1, NotificationWakeSourceFfi::ApnsNse)
        .await
        .expect("empty frozen wake collection should be valid");
    assert!(collected.notifications.is_empty());
    kit.shutdown().await;
    drop(kit);

    let advancing = Marmot::new_with_cursor_persistence(
        tmp.path().to_string_lossy().into_owned(),
        vec!["wss://relay.invalid.test".into()],
        CursorPersistenceFfi::Advance,
        marmot_uniffi::marmot_deployment_white_noise(),
    )
    .unwrap();
    assert_eq!(
        advancing
            .usage_diagnostics_status()
            .unwrap()
            .product_analytics,
        marmot_uniffi::DiagnosticsExporterStatusFfi::ConsentRequired
    );
    advancing.shutdown().await;
    drop(advancing);

    // The same store reopens under the default constructor (Advance): the
    // policy is a per-construction posture, not persisted store state. The
    // final runtime handle must be released before another process/runtime can
    // acquire the root lease.
    let reopened = Marmot::new(
        tmp.path().to_string_lossy().into_owned(),
        vec!["wss://relay.invalid.test".to_string()],
        marmot_uniffi::marmot_deployment_white_noise(),
    )
    .expect("reopen marmot kit with the default Advance policy");
    assert!(!reopened.is_stopping());
    assert_eq!(
        reopened
            .usage_diagnostics_status()
            .unwrap()
            .product_analytics,
        marmot_uniffi::DiagnosticsExporterStatusFfi::ConsentRequired
    );
}

#[tokio::test]
async fn relay_telemetry_settings_binding_round_trips() {
    let (tmp, kit) = fresh_kit();

    let settings = kit
        .relay_telemetry_settings()
        .expect("default telemetry settings");
    assert!(!settings.export_enabled);
    assert_eq!(settings.export_interval_seconds, 60);

    assert!(matches!(
        kit.set_relay_telemetry_settings(RelayTelemetrySettingsFfi {
            export_enabled: true,
            export_interval_seconds: 30
        })
        .await,
        Err(MarmotKitError::ConsentRequired)
    ));
    let receipt = kit
        .set_usage_diagnostics_consent(true)
        .expect("accept combined permission");
    assert_eq!(
        receipt.decision,
        marmot_uniffi::UsageDiagnosticsDecisionFfi::Granted
    );
    let stored = kit
        .set_relay_telemetry_settings(RelayTelemetrySettingsFfi {
            export_enabled: true,
            export_interval_seconds: 30,
        })
        .await
        .expect("set telemetry settings");
    assert!(stored.export_enabled);
    assert_eq!(stored.export_interval_seconds, 30);
    kit.shutdown().await;
    drop(kit);

    let reopened = Marmot::new(
        tmp.path().to_string_lossy().into_owned(),
        vec!["wss://relay.invalid.test".to_string()],
        marmot_uniffi::marmot_deployment_white_noise(),
    )
    .expect("reopen marmot kit");
    assert_eq!(
        reopened
            .relay_telemetry_settings()
            .expect("persisted telemetry settings")
            .export_interval_seconds,
        stored.export_interval_seconds
    );
}

#[tokio::test]
async fn audit_log_settings_binding_round_trips() {
    let (tmp, kit) = fresh_kit();

    let settings = kit.audit_log_settings().expect("default audit settings");
    assert!(!settings.enabled);

    let stored = kit
        .set_audit_log_settings(AuditLogSettingsFfi { enabled: true })
        .await
        .expect("set audit settings");
    assert!(stored.enabled);
    kit.shutdown().await;
    drop(kit);

    let reopened = Marmot::new(
        tmp.path().to_string_lossy().into_owned(),
        vec!["wss://relay.invalid.test".to_string()],
        marmot_uniffi::marmot_deployment_white_noise(),
    )
    .expect("reopen marmot kit");
    let persisted = reopened
        .audit_log_settings()
        .expect("persisted audit settings");
    assert!(persisted.enabled);
}

#[test]
fn audit_log_binding_lists_local_jsonl_logs() {
    let (tmp, kit, account) = fresh_kit_with_account();
    let audit_path = AccountHome::open_with_keychain(
        tmp.path(),
        marmot_uniffi::marmot_deployment_white_noise().keychain_service,
    )
    .expect("reopen account home")
    .account_dir(&account.label)
    .join("audit-binding.jsonl");
    std::fs::write(&audit_path, b"{\"schema_version\":\"marmot-forensics-audit/v4\",\"wall_time_ms\":0,\"engine_id\":\"test-engine\",\"kind\":{\"type\":\"recorder_started\",\"recorder\":\"test\"},\"seq\":1}\n").expect("write audit log");

    let files = kit.audit_log_files().expect("list audit logs");

    assert_eq!(files.len(), 1);
    // The client opens the root it resolved, so paths it reports are canonical.
    assert_eq!(
        files[0].path,
        audit_path.canonicalize().unwrap().to_string_lossy()
    );
    assert_eq!(files[0].file_name, "audit-binding.jsonl");
    assert!(files[0].size_bytes > 0);
}

#[tokio::test]
async fn audit_log_binding_sets_source_and_reports_tracker_update_without_destination() {
    let (_tmp, kit) = fresh_kit();

    let returned = kit
        .set_audit_log_source(AuditLogSourceFfi {
            hardware_model: Some(" iPhone17,3 ".to_owned()),
            platform: Some("ios".to_owned()),
            app_version: Some("   ".to_owned()),
        })
        .expect("set audit source");
    assert_eq!(returned.hardware_model.as_deref(), Some("iPhone17,3"));
    assert_eq!(returned.platform.as_deref(), Some("ios"));
    assert_eq!(returned.app_version, None, "blank fields are cleared");

    kit.set_audit_log_settings(AuditLogSettingsFfi { enabled: true })
        .await
        .expect("enable audit logs");
    let result = kit
        .post_audit_log_tracker_update_v5()
        .await
        .expect("manual tracker pass");
    assert!(result.enabled);
    assert!(result.v5.is_none(), "no destination, no delivery result");
}

#[tokio::test]
/// Public targeted and broad timeline reads validate account and opaque MLS group inputs.
async fn timeline_binding_methods_are_public_and_validate_inputs() {
    let (tmp, kit) = fresh_kit();

    let missing_reaction_account = kit
        .message_reactions("missing".into(), "00aa".into(), "01".repeat(32))
        .expect_err("valid opaque MLS group should reach account lookup");
    assert!(
        matches!(missing_reaction_account, MarmotKitError::UnknownAccount { account_ref } if account_ref == "missing")
    );
    let invalid_reaction_group = kit
        .message_reactions("missing".into(), String::new(), "01".repeat(32))
        .expect_err("empty group should fail before account lookup");
    assert!(matches!(
        invalid_reaction_group,
        MarmotKitError::InvalidHex { .. }
    ));

    let missing_account = kit
        .timeline_messages(
            "missing".into(),
            TimelineMessageQueryFfi {
                limit: Some(25),
                ..TimelineMessageQueryFfi::default()
            },
        )
        .expect_err("missing account should fail");
    assert!(
        matches!(missing_account, MarmotKitError::UnknownAccount { account_ref } if account_ref == "missing")
    );

    let invalid_group = kit
        .timeline_messages(
            "missing".into(),
            TimelineMessageQueryFfi {
                group_id_hex: Some("not-hex".into()),
                limit: Some(25),
                ..TimelineMessageQueryFfi::default()
            },
        )
        .expect_err("invalid group hex should fail before account lookup");
    assert!(matches!(invalid_group, MarmotKitError::InvalidHex { .. }));

    let invalid_cursor = kit
        .timeline_messages(
            "missing".into(),
            TimelineMessageQueryFfi {
                before: Some(1),
                before_message_id: Some("not-hex".into()),
                limit: Some(25),
                ..TimelineMessageQueryFfi::default()
            },
        )
        .expect_err("invalid cursor hex should fail before account lookup");
    assert!(matches!(invalid_cursor, MarmotKitError::InvalidHex { .. }));

    let account = create_account(&tmp).account_id_hex;
    let group = "ab".repeat(16);
    let target = "cd".repeat(32);
    for (at, id) in [(None, None), (Some(1), Some("ef".repeat(32)))] {
        let edits = kit
            .message_edit_history(
                account.clone(),
                group.clone(),
                target.clone(),
                at,
                id.clone(),
                25,
            )
            .unwrap();
        assert!(edits.versions.is_empty() && !edits.has_more_before);
        let votes = kit
            .poll_votes(account.clone(), group.clone(), target.clone(), at, id, 25)
            .unwrap();
        assert!(votes.votes.is_empty() && !votes.has_more_after);
    }
    for (at, id) in [(Some(1), None), (None, Some("ef".repeat(32)))] {
        assert!(
            matches!(kit.message_edit_history(account.clone(), group.clone(), target.clone(), at, id.clone(), 25),
            Err(MarmotKitError::Runtime { details }) if details == "edit cursor requires timestamp and id")
        );
        assert!(
            matches!(kit.poll_votes(account.clone(), group.clone(), target.clone(), at, id, 25),
            Err(MarmotKitError::Runtime { details }) if details == "poll vote cursor requires timestamp and voter")
        );
    }

    assert_eq!(
        kit.thread_reply_context(account.clone(), group.clone(), target.clone())
            .unwrap(),
        None,
        "a parent this device does not store has no context"
    );
    assert!(matches!(
        kit.thread_reply_context(account.clone(), "not-hex".into(), target.clone()),
        Err(MarmotKitError::InvalidHex { .. })
    ));
    assert_eq!(
        marmot_uniffi::conversions::ThreadReplyContextFfi::from(marmot_app::ThreadReplyContext {
            root_message_id: "root".into(),
            root_kind: 9,
            root_author: "root author".into(),
            parent_kind: 1111,
            parent_author: "parent author".into(),
        }),
        marmot_uniffi::conversions::ThreadReplyContextFfi {
            root_message_id_hex: "root".into(),
            root_author: "root author".into(),
            parent_author: "parent author".into(),
            root_kind: 9,
            parent_kind: 1111,
        }
    );

    let subscribe_error = match kit
        .subscribe_timeline_messages("missing".into(), None, Some(25))
        .await
    {
        Ok(_) => panic!("missing account subscription should fail"),
        Err(err) => err,
    };
    assert!(
        matches!(subscribe_error, MarmotKitError::UnknownAccount { account_ref } if account_ref == "missing")
    );
}

#[tokio::test]
async fn chat_list_binding_methods_are_public_and_validate_inputs() {
    let (_tmp, kit) = fresh_kit();

    let missing_account = kit
        .chat_list("missing".into(), false)
        .expect_err("missing account should fail");
    assert!(
        matches!(missing_account, MarmotKitError::UnknownAccount { account_ref } if account_ref == "missing")
    );

    let invalid_group = kit
        .initialize_chat_read_state("missing".into(), "not-hex".into())
        .expect_err("invalid group hex should fail before account lookup");
    assert!(matches!(invalid_group, MarmotKitError::InvalidHex { .. }));

    let invalid_message = kit
        .mark_timeline_message_read("missing".into(), "00aa".into(), "not-hex".into())
        .expect_err("invalid message hex should fail before account lookup");
    assert!(matches!(invalid_message, MarmotKitError::InvalidHex { .. }));

    let invalid_manual_unread = kit
        .set_chat_manually_unread("missing".into(), "not-hex".into(), true)
        .expect_err("invalid group hex should fail before account lookup");
    assert!(matches!(
        invalid_manual_unread,
        MarmotKitError::InvalidHex { .. }
    ));

    let invalid_mute_read = kit
        .chat_notification_settings("missing".into(), "not-hex".into())
        .expect_err("invalid group hex should fail before account lookup");
    assert!(matches!(
        invalid_mute_read,
        MarmotKitError::InvalidHex { .. }
    ));

    let invalid_mute_set = kit
        .set_chat_muted("missing".into(), "not-hex".into(), None)
        .expect_err("invalid group hex should fail before account lookup");
    assert!(matches!(
        invalid_mute_set,
        MarmotKitError::InvalidHex { .. }
    ));

    let invalid_mute_clear = kit
        .clear_chat_muted("missing".into(), "not-hex".into())
        .expect_err("invalid group hex should fail before account lookup");
    assert!(matches!(
        invalid_mute_clear,
        MarmotKitError::InvalidHex { .. }
    ));

    let invalid_mode_set = kit
        .set_chat_notification_mode(
            "missing".into(),
            "not-hex".into(),
            ChatNotificationModeFfi::DirectMentionsOnly,
        )
        .expect_err("invalid group hex should fail before account lookup");
    assert!(matches!(
        invalid_mode_set,
        MarmotKitError::InvalidHex { .. }
    ));

    let invalid_chat_list_row = kit
        .chat_list_row("missing".into(), "not-hex".into())
        .expect_err("invalid group hex should fail before account lookup");
    assert!(matches!(
        invalid_chat_list_row,
        MarmotKitError::InvalidHex { .. }
    ));

    let missing_chat_list_row_account = kit
        .chat_list_row("missing".into(), "00aa".into())
        .expect_err("missing account should fail");
    assert!(
        matches!(missing_chat_list_row_account, MarmotKitError::UnknownAccount { account_ref } if account_ref == "missing")
    );

    let subscribe_error = match kit.subscribe_chat_list("missing".into(), false).await {
        Ok(_) => panic!("missing account subscription should fail"),
        Err(err) => err,
    };
    assert!(
        matches!(subscribe_error, MarmotKitError::UnknownAccount { account_ref } if account_ref == "missing")
    );
}

#[test]
fn message_draft_binding_methods_are_public_and_validate_inputs() {
    let (_tmp, kit) = fresh_kit();
    let attachment = MessageDraftAttachmentFfi {
        id: "attachment-1".into(),
        file_name: "note.txt".into(),
        media_type: "text/plain".into(),
        plaintext: b"draft attachment".to_vec(),
        dim: None,
        thumbhash: None,
        duration_seconds: None,
        waveform_samples: Vec::new(),
    };

    let missing_account = kit
        .message_drafts("missing".into())
        .expect_err("missing account should fail");
    assert!(
        matches!(missing_account, MarmotKitError::UnknownAccount { account_ref } if account_ref == "missing")
    );

    for invalid_group in [
        kit.message_draft("missing".into(), "not-hex".into())
            .map(|_| ()),
        kit.save_message_draft(
            "missing".into(),
            "not-hex".into(),
            "draft".into(),
            None,
            vec![attachment],
        )
        .map(|_| ()),
        kit.delete_message_draft("missing".into(), "not-hex".into()),
    ] {
        let error = invalid_group.expect_err("invalid group hex should fail before account lookup");
        assert!(matches!(error, MarmotKitError::InvalidHex { .. }));
    }
}

#[tokio::test]
async fn message_history_binding_methods_validate_group_hex() {
    let (_tmp, kit) = fresh_kit();

    // Invalid group hex must be rejected with InvalidHex before the account
    // lookup, matching every other group-scoped FFI method (regression for
    // mdk#204: messages() previously passed the host string straight
    // into the query, silently yielding empty history).
    let invalid_group = kit
        .messages("missing".into(), Some("not-hex".into()), Some(25), None)
        .expect_err("invalid group hex should fail before account lookup");
    assert!(matches!(invalid_group, MarmotKitError::InvalidHex { .. }));

    let invalid_subscribe = match kit
        .subscribe_messages("missing".into(), Some("not-hex".into()), Some(25), None)
        .await
    {
        Ok(_) => panic!("invalid group hex subscription should fail"),
        Err(err) => err,
    };
    assert!(matches!(
        invalid_subscribe,
        MarmotKitError::InvalidHex { .. }
    ));

    // Valid hex (even uppercase/whitespace-padded) gets past validation and
    // then fails on the missing account, proving the value was canonicalized
    // rather than treated as an opaque host string.
    let missing_account = kit
        .messages("missing".into(), Some(" ABCD ".into()), Some(25), None)
        .expect_err("missing account should fail after hex validation");
    assert!(
        matches!(missing_account, MarmotKitError::UnknownAccount { account_ref } if account_ref == "missing")
    );

    // send_custom_event shares the group-hex-first validation order.
    let invalid_send = kit
        .send_custom_event(
            "missing".into(),
            "not-hex".into(),
            30078,
            Vec::new(),
            String::new(),
        )
        .await
        .expect_err("invalid group hex should fail before account lookup");
    assert!(matches!(invalid_send, MarmotKitError::InvalidHex { .. }));
}

#[tokio::test]
async fn retry_group_convergence_binding_is_public_and_validates_inputs() {
    let (_tmp, kit) = fresh_kit();

    // The convergence-retry binding (mdk#472) must reject invalid group
    // hex with InvalidHex before any account/runtime work, matching every other
    // group-scoped FFI method.
    let invalid_group = kit
        .retry_group_convergence("missing".into(), "not-hex".into())
        .await
        .expect_err("invalid group hex should fail before account lookup");
    assert!(matches!(invalid_group, MarmotKitError::InvalidHex { .. }));

    // Valid hex gets past validation and then fails on the missing account,
    // proving the value was decoded rather than treated as an opaque string.
    let missing_account = kit
        .retry_group_convergence("missing".into(), "ABCD".into())
        .await
        .expect_err("missing account should fail after hex validation");
    assert!(
        matches!(missing_account, MarmotKitError::UnknownAccount { account_ref } if account_ref == "missing")
    );
}

#[tokio::test]
async fn retention_sweep_binding_is_public_and_requires_a_known_account() {
    let (_tmp, kit) = fresh_kit();

    let missing_account = kit
        .sweep_expired_retention("missing".into(), 1_750_000_000_000)
        .await
        .expect_err("missing account should fail at the runtime boundary");
    assert!(
        matches!(missing_account, MarmotKitError::UnknownAccount { account_ref } if account_ref == "missing")
    );
}

#[tokio::test]
async fn push_v2_server_kem_config_and_registration_round_trip_and_fail_closed() {
    install_mock_keyring();
    let tmp = tempfile::tempdir().expect("tempdir");
    let deployment = marmot_uniffi::marmot_deployment_white_noise();
    let account = AccountHome::open_with_keychain(tmp.path(), deployment.keychain_service.clone())
        .expect("open account home")
        .create_nostr_account()
        .expect("create local account");
    let kit = Marmot::new(
        tmp.path().to_string_lossy().into_owned(),
        vec!["wss://relay.invalid.test".to_string()],
        deployment,
    )
    .expect("open marmot kit");
    kit.start().await.expect("start marmot kit");

    let server_pubkey = nostr::prelude::Keys::generate().public_key().to_hex();
    let valid_kem = vec![0x5a_u8; 1_216];

    // Missing account fails closed cleanly.
    assert!(matches!(
        kit.push_server_kem_config("missing".into(), server_pubkey.clone()),
        Err(MarmotKitError::UnknownAccount { account_ref }) if account_ref == "missing"
    ));

    // Unset server KEM returns Ok(None).
    assert!(
        kit.push_server_kem_config(account.label.clone(), server_pubkey.clone())
            .expect("read unset kem config")
            .is_none()
    );

    // Invalid KEM lengths fail closed without persisting.
    for bad_len in [0_usize, 32, 1_215, 1_217] {
        let check_rejection = |error: MarmotKitError| {
            assert!(
                matches!(error, MarmotKitError::Runtime { ref details }
                if details == "invalid push notification server"),
                "unexpected error for KEM length {bad_len}: {error:?}"
            );
            assert!(
                kit.push_server_kem_config(account.label.clone(), server_pubkey.clone())
                    .unwrap()
                    .is_none()
            );
            assert!(
                kit.push_registration(account.label.clone())
                    .unwrap()
                    .is_none()
            );
        };
        check_rejection(
            kit.set_push_server_kem_public_key(
                account.label.clone(),
                server_pubkey.clone(),
                vec![0x11_u8; bad_len],
            )
            .await
            .expect_err("invalid KEM length"),
        );
        check_rejection(
            kit.upsert_push_registration_v2(
                account.label.clone(),
                PushPlatformFfi::Apns,
                "11".repeat(32),
                server_pubkey.clone(),
                Some(vec![0x11_u8; bad_len]),
                Some("wss://relay.example".into()),
            )
            .await
            .expect_err("invalid inline KEM length"),
        );
    }

    // Register without inline KEM (server_kem_pk = None), then set + read + clear KEM.
    let reg_no_kem = kit
        .upsert_push_registration_v2(
            account.label.clone(),
            PushPlatformFfi::Fcm,
            "fcm-token-1".into(),
            server_pubkey.clone(),
            None,
            Some("wss://relay.example".into()),
        )
        .await
        .expect("registration without inline KEM");
    assert_eq!(reg_no_kem.registration.server_pubkey_hex, server_pubkey);
    assert!(
        kit.push_server_kem_config(account.label.clone(), server_pubkey.clone())
            .unwrap()
            .is_none()
    );

    let stored_kem = kit
        .set_push_server_kem_public_key(
            account.label.clone(),
            server_pubkey.clone(),
            valid_kem.clone(),
        )
        .await
        .expect("set valid 1216-byte server KEM");
    assert_eq!(stored_kem.server_pubkey_hex, server_pubkey);
    assert_eq!(stored_kem.server_kem_pk, valid_kem);
    assert_eq!(stored_kem.server_key_id_hex.len(), 16);

    let read_back = kit
        .push_server_kem_config(account.label.clone(), server_pubkey.clone())
        .expect("read kem config")
        .expect("kem config present");
    assert_eq!(read_back.server_key_id_hex, stored_kem.server_key_id_hex);
    assert_eq!(read_back.server_kem_pk, valid_kem);

    // Inline 1,216-byte KEM persists server config alongside registration.
    let mut rotated_kem = vec![0x7b_u8; 1_216];
    rotated_kem[0] = 0x99;
    let reg_with_kem = kit
        .upsert_push_registration_v2(
            account.label.clone(),
            PushPlatformFfi::Apns,
            "22".repeat(32),
            server_pubkey.clone(),
            Some(rotated_kem.clone()),
            None,
        )
        .await
        .expect("registration with inline KEM");
    assert_eq!(reg_with_kem.registration.server_pubkey_hex, server_pubkey);
    let stored = kit
        .push_registration(account.label.clone())
        .unwrap()
        .expect("inline registration persisted");
    assert!(matches!(stored.platform, PushPlatformFfi::Apns));
    assert_eq!(stored.server_pubkey_hex, server_pubkey);
    let after_inline = kit
        .push_server_kem_config(account.label, server_pubkey)
        .unwrap()
        .expect("inline KEM persisted");
    assert_eq!(after_inline.server_kem_pk, rotated_kem);

    kit.shutdown().await;
}

#[tokio::test]
async fn send_custom_event_to_members_with_client_token_enforces_audience_and_idempotency() {
    use marmot_uniffi::{LocalSendStatusFfi, MarmotOptions, RelayPolicyFfi};
    use nostr_sdk::local_relay::MockRelay;

    install_mock_keyring();
    let relay = MockRelay::run().await.expect("start loopback relay");
    let relay_url = relay.url().await.to_string();
    let tmp = tempfile::tempdir().expect("tempdir");
    let kit = Marmot::new_with_configuration(
        tmp.path().to_string_lossy().into_owned(),
        vec![relay_url.clone()],
        MarmotOptions {
            relay_policy: Some(RelayPolicyFfi::AllowLoopback),
            ..MarmotOptions::for_deployment(marmot_uniffi::marmot_deployment_white_noise())
        },
    )
    .expect("open marmot kit");
    kit.start().await.expect("start marmot kit");

    let account = kit
        .create_identity(
            vec![relay_url.clone()],
            vec![relay_url.clone()],
            Vec::new(),
            false,
        )
        .await
        .expect("create identity");
    let group_id_hex = kit
        .create_group(
            account.account_id_hex.clone(),
            "secret-answers".into(),
            Vec::new(),
            None,
        )
        .await
        .expect("create group")
        .group_id_hex
        .expect("created group must carry a group id");

    let expect_err = |res: Result<_, MarmotKitError>, msg: &str| match res {
        Ok(_) => panic!("{msg}"),
        Err(err) => err,
    };

    // Malformed group hex fails before account lookup.
    let invalid_group = expect_err(
        kit.send_custom_event_to_members_with_client_token(
            "missing".into(),
            "not-hex".into(),
            1202,
            Vec::new(),
            "{}".into(),
            vec![account.account_id_hex.clone()],
            "tok-bad-group".into(),
        )
        .await,
        "invalid group hex must fail before account lookup",
    );
    assert!(matches!(invalid_group, MarmotKitError::InvalidHex { .. }));

    // Empty and malformed member lists are rejected before admission.
    let empty_members = expect_err(
        kit.send_custom_event_to_members_with_client_token(
            account.account_id_hex.clone(),
            group_id_hex.clone(),
            1202,
            Vec::new(),
            "{}".into(),
            Vec::new(),
            "tok-empty-members".into(),
        )
        .await,
        "empty member list must be rejected",
    );
    assert!(
        matches!(empty_members, MarmotKitError::Runtime { details } if details.contains("at least one account"))
    );

    let bad_member = expect_err(
        kit.send_custom_event_to_members_with_client_token(
            account.account_id_hex.clone(),
            group_id_hex.clone(),
            1202,
            Vec::new(),
            "{}".into(),
            vec!["not-32-byte-hex".into()],
            "tok-bad-member".into(),
        )
        .await,
        "malformed member hex must be rejected",
    );
    assert!(
        matches!(bad_member, MarmotKitError::Runtime { details } if details.contains("32 bytes of hexadecimal"))
    );

    let other_account = "bb".repeat(32);
    let extra_account = "cc".repeat(32);
    let tags = vec![
        vec!["p".into(), other_account.clone()],
        vec!["e".into(), "dd".repeat(32)],
        vec!["details".into(), r#"{"action":"interrupt"}"#.into()],
    ];
    let content = "secret answer".to_owned();

    // Allowed audience (every active group member listed) succeeds.
    let accepted = kit
        .send_custom_event_to_members_with_client_token(
            account.account_id_hex.clone(),
            group_id_hex.clone(),
            1202,
            tags.clone(),
            content.clone(),
            vec![account.account_id_hex.clone(), other_account.clone()],
            "tok-allowed".into(),
        )
        .await
        .expect("admit allowed members-limited custom event");
    assert_eq!(accepted.client_token, "tok-allowed");
    assert!(!accepted.message_id_hex.is_empty());

    // Repeating the same token with reordered, mixed-case, duplicated members
    // returns the same identity; a different member set with that token fails.
    let replayed = kit
        .send_custom_event_to_members_with_client_token(
            account.account_id_hex.clone(),
            group_id_hex.clone(),
            1202,
            tags.clone(),
            content.clone(),
            vec![
                other_account.to_uppercase(),
                account.account_id_hex.to_uppercase(),
                account.account_id_hex.clone(),
            ],
            "tok-allowed".into(),
        )
        .await
        .expect("normalized member replay must be idempotent");
    assert_eq!(replayed.message_id_hex, accepted.message_id_hex);

    let mismatched = expect_err(
        kit.send_custom_event_to_members_with_client_token(
            account.account_id_hex.clone(),
            group_id_hex.clone(),
            1202,
            tags.clone(),
            content.clone(),
            vec![account.account_id_hex.clone(), extra_account.clone()],
            "tok-allowed".into(),
        )
        .await,
        "reusing a token with a different member list must be rejected",
    );
    assert!(matches!(mismatched, MarmotKitError::Runtime { .. }));

    let wait_settled = |token: &'static str| {
        let kit = kit.clone();
        let account_ref = account.account_id_hex.clone();
        let group_id_hex = group_id_hex.clone();
        async move {
            wait_until(
                || match kit
                    .local_send_status(account_ref.clone(), group_id_hex.clone(), token.into())
                    .expect("read local send status")
                {
                    Some(
                        LocalSendStatusFfi::Queued { .. } | LocalSendStatusFfi::EngineOwned { .. },
                    )
                    | None => None,
                    Some(settled) => Some(settled),
                },
                "local send should settle within 10s",
            )
            .await
        }
    };

    let completed = wait_settled("tok-allowed").await;
    assert!(matches!(
        completed,
        LocalSendStatusFfi::Completed { summary } if summary.published > 0
    ));

    // Omitting an active group member (the sender) is admitted locally and
    // asynchronously refused by the engine as RefusedNewMembers.
    let refused_acceptance = kit
        .send_custom_event_to_members_with_client_token(
            account.account_id_hex.clone(),
            group_id_hex.clone(),
            1202,
            tags,
            r#"{"answer":"refused"}"#.into(),
            vec![extra_account],
            "tok-refused".into(),
        )
        .await
        .expect("unlisted-member send is admitted locally and refused asynchronously");
    assert_eq!(refused_acceptance.client_token, "tok-refused");
    assert!(matches!(
        wait_settled("tok-refused").await,
        LocalSendStatusFfi::RefusedNewMembers
    ));

    kit.shutdown_and_close()
        .await
        .expect("shutdown and close marmot kit");
}

#[tokio::test]
async fn group_mls_state_reports_encryption_status_for_active_and_terminal_groups() {
    use cgka_traits::{DEFAULT_CIPHERSUITE_ID, TransportEndpoint};
    use marmot_app::{AccountSetupRequest, MarmotApp, MarmotAppConfig};
    use marmot_uniffi::conversions::{GroupEncryptionStatusFfi, GroupLifecycleStateFfi};
    use marmot_uniffi::{MarmotOptions, RelayPolicyFfi};
    use nostr_sdk::local_relay::MockRelay;

    install_mock_keyring();
    let relay = MockRelay::run().await.expect("start loopback relay");
    let relay_url = relay.url().await.to_string();
    let endpoint = TransportEndpoint(relay_url.clone());
    let tmp = tempfile::tempdir().expect("tempdir");

    // Seed an account and a classical-only group through MarmotApp, then reopen
    // through the exported Marmot UniFFI handle (which enables PQ by default).
    let (account_id_hex, classical_group_hex) = {
        let config = MarmotAppConfig::white_noise()
            .with_allow_loopback_relay_endpoints(true)
            .with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID]);
        let account_home =
            AccountHome::open_with_keychain(tmp.path(), config.deployment.keychain_service.clone())
                .expect("open keychain account home");
        let app = MarmotApp::try_with_relays_and_account_home_and_config(
            tmp.path(),
            vec![relay_url.clone()],
            account_home,
            config,
        )
        .expect("open classical MarmotApp");
        let runtime = app.runtime();
        let account = runtime
            .create_identity(AccountSetupRequest {
                default_relays: vec![endpoint.clone()],
                bootstrap_relays: vec![endpoint.clone()],
                publish_missing_relay_lists: true,
                publish_initial_key_package: true,
                ..Default::default()
            })
            .await
            .expect("create identity");
        let group = runtime
            .create_group(&account.account.account_id_hex, "classical-chat", &[], None)
            .await
            .expect("create classical group")
            .operation
            .expect("classical group id");
        runtime
            .shutdown_and_close()
            .await
            .expect("shutdown classical runtime");
        (
            account.account.account_id_hex,
            hex::encode(group.as_slice()),
        )
    };

    let kit = Marmot::new_with_configuration(
        tmp.path().to_string_lossy().into_owned(),
        vec![relay_url.clone()],
        MarmotOptions {
            relay_policy: Some(RelayPolicyFfi::AllowLoopback),
            ..MarmotOptions::for_deployment(marmot_uniffi::marmot_deployment_white_noise())
        },
    )
    .expect("open marmot kit");
    kit.start().await.expect("start marmot kit");

    // Classical group reports Classical through both group_mls_state and snapshot.
    let classical_state = kit
        .group_mls_state(account_id_hex.clone(), classical_group_hex.clone())
        .await
        .expect("read classical group_mls_state");
    assert_eq!(
        classical_state.encryption_status,
        GroupEncryptionStatusFfi::Classical
    );
    let classical_snapshot = kit
        .group_conversation_snapshot(account_id_hex.clone(), classical_group_hex)
        .await
        .expect("read classical snapshot");
    assert_eq!(
        classical_snapshot.details.mls_state.encryption_status,
        GroupEncryptionStatusFfi::Classical
    );

    // Newly created group on the default suite reports PostQuantum.
    let pq_group_hex = kit
        .create_group(account_id_hex.clone(), "pq-chat".into(), Vec::new(), None)
        .await
        .expect("create pq group")
        .group_id_hex
        .expect("pq group id");
    let pq_state = kit
        .group_mls_state(account_id_hex.clone(), pq_group_hex.clone())
        .await
        .expect("read pq group_mls_state");
    assert_eq!(
        pq_state.encryption_status,
        GroupEncryptionStatusFfi::PostQuantum
    );
    let pq_snapshot = kit
        .group_conversation_snapshot(account_id_hex.clone(), pq_group_hex.clone())
        .await
        .expect("read pq snapshot");
    assert_eq!(
        pq_snapshot.details.mls_state.encryption_status,
        GroupEncryptionStatusFfi::PostQuantum
    );

    // Terminal disbanded group gives no affirmative badge signal.
    let state_sub = kit
        .subscribe_group_state(account_id_hex.clone(), pq_group_hex.clone())
        .await
        .expect("subscribe group state");
    kit.enable_group_disbanding(account_id_hex.clone(), pq_group_hex.clone())
        .await
        .expect("enable disbanding");
    kit.disband_group(account_id_hex.clone(), pq_group_hex.clone())
        .await
        .expect("disband group");
    let mut last = state_sub.snapshot().expect("initial group state snapshot");
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        while !last.disbanded {
            last = state_sub
                .next()
                .await
                .expect("group state stream stays open");
        }
    })
    .await
    .expect("disband should settle on loopback relay");
    let disbanded_state = kit
        .group_mls_state(account_id_hex, pq_group_hex)
        .await
        .expect("read disbanded group_mls_state");
    assert_eq!(
        disbanded_state.lifecycle_state,
        GroupLifecycleStateFfi::Disbanded
    );
    assert_eq!(
        disbanded_state.encryption_status,
        GroupEncryptionStatusFfi::Unavailable
    );

    kit.shutdown_and_close()
        .await
        .expect("shutdown and close marmot kit");
}

#[tokio::test]
async fn relay_warning_dismissal_exports_survive_cancellation_and_emit_event() {
    use cgka_traits::TransportEndpoint;
    use marmot_app::{AccountSetupRequest, MarmotApp, MarmotAppConfig};
    use marmot_uniffi::conversions::{
        AccountRelayHealthFfi, MarmotEventFfi, RelayWarningKindFfi, RelayWarningSeverityFfi,
    };
    use marmot_uniffi::{MarmotOptions, RelayPolicyFfi};
    use nostr_sdk::local_relay::MockRelay;

    install_mock_keyring();
    let relay = MockRelay::run().await.expect("start loopback relay");
    let relay_url = relay.url().await.to_string();
    let endpoint = TransportEndpoint(relay_url.clone());
    let tmp = tempfile::tempdir().expect("tempdir");

    let account_id_hex = {
        let config = MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
        let account_home =
            AccountHome::open_with_keychain(tmp.path(), config.deployment.keychain_service.clone())
                .expect("open keychain account home");
        let app = MarmotApp::try_with_relays_and_account_home_and_config(
            tmp.path(),
            vec![relay_url.clone()],
            account_home,
            config,
        )
        .expect("open MarmotApp");
        let runtime = app.runtime();
        let account = runtime
            .create_identity(AccountSetupRequest {
                default_relays: vec![endpoint.clone()],
                bootstrap_relays: vec![endpoint.clone()],
                publish_missing_relay_lists: true,
                publish_initial_key_package: false,
                ..Default::default()
            })
            .await
            .expect("create identity");
        runtime
            .shutdown_and_close()
            .await
            .expect("shutdown setup runtime");
        account.account.account_id_hex
    };

    let kit = Marmot::new_with_configuration(
        tmp.path().to_string_lossy().into_owned(),
        vec![relay_url.clone()],
        MarmotOptions {
            relay_policy: Some(RelayPolicyFfi::AllowLoopback),
            ..MarmotOptions::for_deployment(marmot_uniffi::marmot_deployment_white_noise())
        },
    )
    .expect("open marmot kit");

    let wait_for_health =
        |events: Arc<marmot_uniffi::subscriptions::EventsSubscription>,
         predicate: fn(&AccountRelayHealthFfi) -> bool| {
            let kit = &kit;
            let account_id_hex = &account_id_hex;
            async move {
                tokio::time::timeout(std::time::Duration::from_secs(20), async {
                    loop {
                        match events.next().await {
                            Some(MarmotEventFfi::RelayHealthChanged {
                                account_id_hex: id, ..
                            }) if id == *account_id_hex => {
                                let health = kit
                                    .account_relay_health(account_id_hex.clone())
                                    .await
                                    .expect("read relay health after RelayHealthChanged");
                                if predicate(&health) {
                                    return health;
                                }
                            }
                            Some(_) => {}
                            None => {
                                panic!("event stream closed while waiting for RelayHealthChanged")
                            }
                        }
                    }
                })
                .await
                .expect("expected relay health state via RelayHealthChanged")
            }
        };

    let initial = kit
        .account_relay_health(account_id_hex.clone())
        .await
        .expect("read persisted relay health before startup");
    assert!(
        initial
            .warnings
            .iter()
            .any(|w| w.kind == RelayWarningKindFfi::SingleInboxRelay && !w.dismissed)
    );
    assert_eq!(
        initial.active_highest_severity,
        Some(RelayWarningSeverityFfi::Notice)
    );
    let single_fp = initial
        .warnings
        .iter()
        .find(|w| w.kind == RelayWarningKindFfi::SingleInboxRelay)
        .expect("single inbox warning present")
        .affected_relays_fingerprint
        .clone();

    // Critical warnings are rejected with a typed error.
    for critical_kind in [
        RelayWarningKindFfi::InboxListEmpty,
        RelayWarningKindFfi::NoAllowedInboxRelay,
        RelayWarningKindFfi::AllInboxRelaysUnreachable,
    ] {
        let err = kit
            .dismiss_relay_warning(account_id_hex.clone(), critical_kind, single_fp.clone())
            .await
            .expect_err("critical warnings must not be dismissible");
        assert!(matches!(err, MarmotKitError::RelayWarningNotDismissible));
    }

    let events = kit.subscribe_events();
    // Poll dismiss_relay_warning once and immediately cancel (drop) the caller future.
    {
        let mut call = Box::pin(kit.__ffi_dismiss_relay_warning(
            account_id_hex.clone(),
            RelayWarningKindFfi::SingleInboxRelay,
            single_fp,
        ));
        assert!(futures::poll!(&mut call).is_pending());
    }
    let after_dismiss = wait_for_health(events, |health| {
        health
            .warnings
            .iter()
            .any(|w| w.kind == RelayWarningKindFfi::SingleInboxRelay && w.dismissed)
    })
    .await;
    assert_eq!(after_dismiss.active_highest_severity, None);

    let events = kit.subscribe_events();
    // Poll clear_dismissed_relay_warnings once and immediately cancel (drop) the caller future.
    {
        let mut call = Box::pin(kit.__ffi_clear_dismissed_relay_warnings(account_id_hex.clone()));
        assert!(futures::poll!(&mut call).is_pending());
    }
    let after_clear = wait_for_health(events, |health| {
        health
            .warnings
            .iter()
            .any(|w| w.kind == RelayWarningKindFfi::SingleInboxRelay && !w.dismissed)
    })
    .await;
    assert_eq!(
        after_clear.active_highest_severity,
        Some(RelayWarningSeverityFfi::Notice)
    );

    kit.shutdown_and_close()
        .await
        .expect("shutdown and close marmot kit");
}

#[tokio::test]
async fn relay_repair_propose_revalidates_and_applies_via_uniffi() {
    use cgka_traits::TransportEndpoint;
    use marmot_app::{AccountRelayListStatus, AccountSetupRequest, MarmotApp, MarmotAppConfig};
    use marmot_uniffi::conversions::{
        RelayRepairModeFfi, RelayRepairReasonFfi, RelayRepairScopeFfi,
    };
    use marmot_uniffi::{MarmotOptions, RelayPolicyFfi};
    use nostr_sdk::local_relay::MockRelay;

    install_mock_keyring();
    let dir = tempfile::tempdir().expect("tempdir");
    let relay_a = MockRelay::run().await.expect("start mock relay a");
    let relay_b = MockRelay::run().await.expect("start mock relay b");
    let relay_a_url = relay_a.url().await.to_string();
    let relay_b_url = relay_b.url().await.to_string();
    let retired = format!(
        "wss://{}",
        marmot_app::retired_relay_hosts()
            .first()
            .expect("retired relay host")
    );

    let account_id_hex = {
        let config = MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
        let account_home =
            AccountHome::open_with_keychain(dir.path(), config.deployment.keychain_service.clone())
                .expect("open keychain account home");
        let app = MarmotApp::try_with_relays_and_account_home_and_config(
            dir.path(),
            vec![relay_a_url.clone(), relay_b_url.clone()],
            account_home,
            config,
        )
        .expect("open MarmotApp");
        let runtime = app.runtime();
        let account = runtime
            .create_identity(AccountSetupRequest {
                default_relays: vec![
                    TransportEndpoint(relay_a_url.clone()),
                    TransportEndpoint(relay_b_url.clone()),
                ],
                bootstrap_relays: vec![
                    TransportEndpoint(relay_a_url.clone()),
                    TransportEndpoint(relay_b_url.clone()),
                ],
                publish_missing_relay_lists: false,
                publish_initial_key_package: false,
                ..Default::default()
            })
            .await
            .expect("create identity");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let mut lists = AccountRelayListStatus::empty();
        lists.inbox.created_at = now + 10;
        lists.inbox.event_id = Some("seeded-uniffi-inbox-event".into());
        lists.inbox.relays = vec![relay_a_url.clone(), relay_b_url.clone(), retired.clone()];
        lists.inbox.raw_tags = Some(vec![
            vec!["relay".into(), relay_a_url.clone()],
            vec!["relay".into(), relay_b_url.clone()],
            vec!["relay".into(), retired.clone()],
            vec!["client".into(), "uniffi-test".into()],
        ]);
        lists.inbox.content = Some("keep-uniffi-inbox-content".into());
        lists.bootstrap_relays = vec![relay_a_url.clone(), relay_b_url.clone()];
        lists.refresh();
        app.directory()
            .remember_directory_relay_lists(&account.account.account_id_hex, &lists)
            .expect("seed cached inbox list");
        runtime
            .shutdown_and_close()
            .await
            .expect("shutdown setup runtime");
        account.account.account_id_hex
    };

    let kit = Marmot::new_with_configuration(
        dir.path().to_string_lossy().into_owned(),
        vec![relay_a_url.clone(), relay_b_url.clone()],
        MarmotOptions {
            relay_policy: Some(RelayPolicyFfi::AllowLoopback),
            ..MarmotOptions::for_deployment(marmot_uniffi::marmot_deployment_white_noise())
        },
    )
    .expect("open marmot kit");

    let proposal = kit
        .propose_relay_repair(account_id_hex.clone(), RelayRepairScopeFfi::InboxOnly)
        .await
        .expect("propose relay repair");
    assert_eq!(proposal.mode, RelayRepairModeFfi::Applicable);
    assert_eq!(proposal.removing.len(), 1);
    assert_eq!(proposal.removing[0].url, retired);
    assert_eq!(
        proposal.removing[0].reason,
        Some(RelayRepairReasonFfi::Retired)
    );

    // Tampering with the proposal triggers StaleRelayRepairProposal without publishing.
    let mut stale = proposal.clone();
    stale.proposal_id = "tampered".into();
    let err = kit
        .apply_relay_repair(account_id_hex.clone(), stale)
        .await
        .expect_err("tampered proposal must fail as stale");
    assert!(matches!(err, MarmotKitError::StaleRelayRepairProposal));

    let outcome = kit
        .apply_relay_repair(account_id_hex.clone(), proposal)
        .await
        .expect("apply relay repair");
    assert!(outcome.inbox_published);
    assert!(!outcome.nip65_published);
    assert!(outcome.inbox_event_id.is_some());
    assert!(outcome.inbox_error.is_none());

    let after = kit
        .propose_relay_repair(account_id_hex.clone(), RelayRepairScopeFfi::InboxOnly)
        .await
        .expect("re-propose after apply");
    assert_eq!(after.mode, RelayRepairModeFfi::NoChanges);

    kit.shutdown_and_close()
        .await
        .expect("shutdown and close marmot kit");
}
