#![expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Once};

use marmot_account::{
    AccountHome, AccountHomeError, AccountHomeResult, AccountSecretStore, AccountSetupKind,
    AccountSetupPhase, AccountSetupState, AccountSummary, ExternalSecretMode, KeychainSecretStore,
    LocalFileSecretStore, Nip46Removal, Nip46SessionRecord, PendingCredentialCleanupReport,
};
use nostr::nips::nip19::FromBech32;
use nostr::nips::nip49::{EncryptedSecretKey, KeySecurity};
use zeroize::Zeroizing;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

/// Install an in-memory mock as the process-global default keyring store so
/// keychain-backed homes work on headless hosts; `AccountHome` skips its own
/// platform init when a default store already exists. Tests isolate their
/// entries through distinct service names.
///
/// `AccountHome::initialize_platform_keyring_store` also installs a
/// `keyring_core::mock::Store` under `#[cfg(test)]`. Whichever path runs
/// first wins; the other becomes a no-op because of the `get_default_store`
/// guard. Both code paths use the same process-global mock store, so test
/// isolation comes from distinct service names rather than separate stores.
fn install_mock_keyring() {
    static KEYRING_INIT: Once = Once::new();
    KEYRING_INIT.call_once(|| {
        if keyring_core::get_default_store().is_none() {
            let store = keyring_core::mock::Store::new().expect("create mock keyring store");
            keyring_core::set_default_store(store);
        }
    });
}

#[test]
fn account_home_create_lists_and_reopens_generated_account_without_exposing_secret() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());

    let created = home.create_nostr_account().unwrap();
    assert_eq!(created.label, created.account_id_hex);
    assert_eq!(created.account_id_hex.len(), 64);
    assert!(created.local_signing);

    let listed = home.accounts().unwrap();
    assert_eq!(listed, vec![created.clone()]);
    let listed_json = serde_json::to_value(&listed[0]).unwrap();
    assert_eq!(listed_json["label"], created.account_id_hex);
    assert!(listed_json.get("secret_key_hex").is_none());

    let reopened = AccountHome::open(dir.path());
    assert_eq!(reopened.account(&created.account_id_hex).unwrap(), created);
    assert_eq!(
        reopened
            .load_signing_keys(&created.account_id_hex)
            .unwrap()
            .public_key()
            .to_hex(),
        created.account_id_hex
    );
}

#[test]
fn account_home_marks_local_file_secret_storage_and_locks_permissions() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());

    let created = home.create_nostr_account().unwrap();

    let secret_path = dir
        .path()
        .join("accounts")
        .join(&created.account_id_hex)
        .join("secret.json");
    let secret_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&secret_path).unwrap()).unwrap();
    assert_eq!(secret_json["version"], 1);
    assert_eq!(secret_json["backend"], "local-dev-file");
    assert!(secret_json["secret_key_hex"].as_str().is_some());

    #[cfg(unix)]
    assert_eq!(
        std::fs::metadata(secret_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn account_home_import_accepts_nsec_and_reopens_the_same_identity() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let nsec = "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99";

    let imported = home.import_nostr_account(nsec).unwrap();
    let reopened = AccountHome::open(dir.path());

    assert_eq!(
        reopened.account(&imported.account_id_hex).unwrap(),
        imported
    );
    assert_eq!(
        reopened
            .load_signing_keys(&imported.account_id_hex)
            .unwrap()
            .public_key()
            .to_hex(),
        imported.account_id_hex
    );
}

#[test]
fn runtime_import_recovers_journal_before_secret_or_account_record() {
    let dir = tempfile::tempdir().unwrap();
    let keys = nostr::prelude::Keys::generate();
    let account_id = keys.public_key().to_hex();
    let account_dir = dir.path().join("accounts").join(&account_id);
    std::fs::create_dir_all(&account_dir).unwrap();
    std::fs::write(
        account_dir.join(".account-setup.json"),
        serde_json::to_vec(&AccountSetupState {
            account_id_hex: account_id.clone(),
            reused_account_id_credential: false,
            kind: AccountSetupKind::ImportedIdentity,
            phase: AccountSetupPhase::LocalStateCreated,
        })
        .unwrap(),
    )
    .unwrap();

    let home = AccountHome::open(dir.path());
    let imported = home
        .import_nostr_account_idempotent(&keys.secret_key().to_secret_hex())
        .unwrap();

    assert_eq!(imported.account().account_id_hex, account_id);
    assert_eq!(home.accounts().unwrap().len(), 1);
    assert_eq!(
        home.load_signing_keys(&account_id).unwrap().public_key(),
        keys.public_key()
    );
}

#[test]
fn runtime_import_recovers_journal_and_secret_before_account_record() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let keys = nostr::prelude::Keys::generate();
    let account_id = keys.public_key().to_hex();
    let account = home
        .import_nostr_account(&keys.secret_key().to_secret_hex())
        .unwrap();
    std::fs::remove_file(home.account_dir(&account.label).join("account.json")).unwrap();
    std::fs::write(
        home.account_dir(&account.label).join(".account-setup.json"),
        serde_json::to_vec(&AccountSetupState {
            account_id_hex: account_id.clone(),
            reused_account_id_credential: false,
            kind: AccountSetupKind::ImportedIdentity,
            phase: AccountSetupPhase::LocalStateCreated,
        })
        .unwrap(),
    )
    .unwrap();

    let imported = home
        .import_nostr_account_idempotent(&keys.secret_key().to_secret_hex())
        .unwrap();

    assert_eq!(imported.account().account_id_hex, account_id);
    assert_eq!(home.accounts().unwrap().len(), 1);
}

#[test]
fn setup_phase_update_fails_when_journal_is_missing() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let account = home.create_nostr_account().unwrap();

    assert!(matches!(
        home.set_account_setup_phase(
            &account.label,
            AccountSetupPhase::KeyPackagePublicationStarted
        ),
        Err(AccountHomeError::AccountSetupStateMissing)
    ));
}

#[test]
fn unpublished_setup_rollback_prevents_a_later_publication_intent_write() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let publisher = home.clone();
    let account = home.create_nostr_account_for_setup().unwrap();

    let (eligible, wait_eligible) = std::sync::mpsc::sync_channel(0);
    let (starting, wait_starting) = std::sync::mpsc::sync_channel(0);
    let label = &account.label;
    std::thread::scope(|scope| {
        let publication = scope.spawn(move || {
            wait_eligible.recv().unwrap();
            starting.send(()).unwrap();
            publisher.set_account_setup_phase(label, AccountSetupPhase::BootstrapPublicationStarted)
        });
        home.rollback_account_setup(&account, move || {
            // Let the publisher start once rollback has passed its eligibility check.
            eligible.send(()).unwrap();
            wait_starting.recv().unwrap();
            Ok::<_, AccountHomeError>(())
        })
        .unwrap();
        assert!(matches!(
            publication.join().unwrap(),
            Err(AccountHomeError::UnknownAccount(removed)) if removed == *label
        ));
    });

    let reopened = AccountHome::open(dir.path());
    assert!(reopened.accounts().unwrap().is_empty());
    assert!(!reopened.account_dir(&account.label).exists());
}

#[test]
fn generic_setup_rollback_preserves_recovered_account_id_credential() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemorySecretStore::default());
    store.account_id_keyed.store(true, Ordering::SeqCst);
    let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
    let keys = nostr::prelude::Keys::generate();
    let secret = keys.secret_key().to_secret_hex();
    let original = home.import_account("old-label", &secret).unwrap();
    std::fs::remove_dir_all(home.account_dir(&original.label)).unwrap();
    let imported = home.import_nostr_account_idempotent(&secret).unwrap();
    let account = imported.account();

    let reopened = AccountHome::open_with_secret_store(dir.path(), store.clone());
    reopened
        .rollback_account_setup(account, || Ok::<_, AccountHomeError>(()))
        .unwrap();

    assert!(matches!(
        reopened.account(&account.label),
        Err(AccountHomeError::UnknownAccount(label)) if label == account.label
    ));
    assert!(!reopened.account_dir(&account.label).exists());
    assert_eq!(
        store.load_secret(account).unwrap().secret_key(),
        keys.secret_key()
    );
}

#[test]
fn import_rollback_public_api_preserves_publishing_accounts() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    for publishing in [false, true] {
        let keys = nostr::prelude::Keys::generate();
        let imported = home
            .import_nostr_account_idempotent(&keys.secret_key().to_secret_hex())
            .unwrap();
        let account = imported.account();
        if publishing {
            home.set_account_setup_phase(
                &account.label,
                AccountSetupPhase::BootstrapPublicationStarted,
            )
            .unwrap();
        }

        home.rollback_nostr_account_import(&imported).unwrap();

        let reopened = AccountHome::open(dir.path());
        if publishing {
            assert_eq!(reopened.account(&account.label).unwrap(), *account);
            assert_eq!(
                reopened
                    .load_signing_keys(&account.label)
                    .unwrap()
                    .public_key(),
                keys.public_key()
            );
        } else {
            assert!(matches!(
                reopened.account(&account.label),
                Err(AccountHomeError::UnknownAccount(label)) if label == account.label
            ));
            assert!(!reopened.account_dir(&account.label).exists());
        }
    }
}

/// Runtime readiness polls read the journal while background setup advances
/// it. Holding a reader's handle across the phase write pins the widest race
/// window deterministically: the reader must still see one complete journal.
#[cfg(unix)]
#[test]
fn setup_phase_update_leaves_an_open_journal_reader_a_complete_record() {
    use std::io::Read;

    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let account = home.create_nostr_account_for_setup().unwrap();
    let journal = home.account_dir(&account.label).join(".account-setup.json");
    let mut reader = std::fs::File::open(&journal).unwrap();

    home.set_account_setup_phase(&account.label, AccountSetupPhase::LocalReady)
        .unwrap();

    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes).unwrap();
    let observed: AccountSetupState = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(observed.phase, AccountSetupPhase::LocalStateCreated);
    assert_eq!(
        home.account_setup_state(&account.label)
            .unwrap()
            .unwrap()
            .phase,
        AccountSetupPhase::LocalReady
    );
    assert_eq!(
        std::fs::metadata(&journal).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

/// Readiness also reads the onboarding checkpoint, which every onboarding step
/// rewrites. An open reader must keep the whole previous checkpoint.
#[cfg(unix)]
#[test]
fn onboarding_checkpoint_rewrite_leaves_an_open_reader_the_previous_checkpoint() {
    use std::io::Read;

    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let account = home.create_nostr_account().unwrap();
    home.set_account_onboarding(&account.label, br#"{"revision":1}"#)
        .unwrap();
    let checkpoint = home.account_dir(&account.label).join("onboarding.json");
    let mut reader = std::fs::File::open(&checkpoint).unwrap();

    home.set_account_onboarding(&account.label, br#"{"revision":2}"#)
        .unwrap();

    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, br#"{"revision":1}"#);
    assert_eq!(
        home.account_onboarding(&account.label).unwrap().unwrap(),
        br#"{"revision":2}"#
    );
}

#[test]
fn generated_setup_context_is_private_and_removed_with_the_journal() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let account = home.create_nostr_account_for_setup().unwrap();
    let context = br#"{"default_relays":["wss://relay.example"]}"#;

    home.set_account_setup_context(&account.label, context)
        .unwrap();

    assert_eq!(
        home.account_setup_context(&account.label)
            .unwrap()
            .as_deref(),
        Some(context.as_slice())
    );
    let context_path = home
        .account_dir(&account.label)
        .join(".account-setup-context.json");
    #[cfg(unix)]
    assert_eq!(
        std::fs::metadata(&context_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    home.complete_account_setup(&account.label).unwrap();
    assert!(!context_path.exists());
    assert!(home.account_setup_state(&account.label).unwrap().is_none());
}

#[test]
fn generated_setup_context_is_absent_until_written() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let account = home.create_nostr_account_for_setup().unwrap();

    assert!(
        home.account_setup_context(&account.label)
            .unwrap()
            .is_none()
    );
}

#[test]
fn generated_setup_context_write_requires_a_setup_journal() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let account = home.create_nostr_account().unwrap();

    assert!(matches!(
        home.set_account_setup_context(&account.label, b"{}"),
        Err(AccountHomeError::AccountSetupStateMissing)
    ));
}

#[test]
fn account_home_idempotent_import_reuses_existing_identity() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let nsec = "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99";

    let first = home.import_account_idempotent("agent", nsec).unwrap();
    let second = home.import_account_idempotent("agent", nsec).unwrap();

    assert_eq!(second, first);
    assert_eq!(home.accounts().unwrap(), vec![first]);
}

#[test]
fn account_home_idempotent_import_reactivates_signed_out_identity() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let nsec = "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99";
    home.import_account_idempotent("agent", nsec).unwrap();
    home.set_account_signed_out("agent", true).unwrap();

    let imported = home.import_account_idempotent("agent", nsec).unwrap();

    assert!(!imported.signed_out);
    assert!(!home.account("agent").unwrap().signed_out);
}

/// An account whose device was unlinked stays signed out: neither signing in
/// nor importing its key again reactivates it, and removing it clears the
/// mark with the rest of the account (mdk#2628 D67).
#[test]
fn account_home_unlinked_account_stays_signed_out_until_removed() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let nsec = "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99";
    home.import_account_idempotent("agent", nsec).unwrap();

    let unlinked = home.mark_account_unlinked("agent").unwrap();
    assert!(unlinked.unlinked && unlinked.signed_out);
    assert_eq!(home.account("agent").unwrap(), unlinked);
    assert_eq!(home.mark_account_unlinked("agent").unwrap(), unlinked);

    assert!(matches!(
        home.set_account_signed_out("agent", false),
        Err(AccountHomeError::AccountUnlinked(label)) if label == "agent"
    ));
    assert!(matches!(
        home.import_account_idempotent("agent", nsec),
        Err(AccountHomeError::AccountUnlinked(label)) if label == "agent"
    ));
    assert_eq!(
        home.set_account_signed_out("agent", true).unwrap(),
        unlinked
    );
    assert_eq!(home.account("agent").unwrap(), unlinked);

    home.remove_account("agent").unwrap();
    let again = home.import_account_idempotent("agent", nsec).unwrap();
    assert!(!again.unlinked && !again.signed_out);
}

#[test]
fn account_home_idempotent_import_repairs_interrupted_record_first_import() {
    let dir = tempfile::tempdir().unwrap();
    let keys = nostr::prelude::Keys::generate();
    let account = AccountSummary {
        label: "agent".to_owned(),
        account_id_hex: keys.public_key().to_hex(),
        local_signing: true,
        external_signing: false,
        signed_out: false,
        unlinked: false,
    };
    let account_dir = dir.path().join("accounts").join(&account.label);
    std::fs::create_dir_all(&account_dir).unwrap();
    std::fs::write(
        account_dir.join("account.json"),
        serde_json::to_vec(&account).unwrap(),
    )
    .unwrap();
    let home = AccountHome::open(dir.path());

    let repaired = home
        .import_account_idempotent("agent", &keys.secret_key().to_secret_hex())
        .unwrap();

    assert_eq!(repaired, account);
    assert_eq!(
        home.load_signing_keys("agent").unwrap().public_key(),
        keys.public_key()
    );
}

#[test]
fn account_home_accounts_skips_unreadable_records() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());

    let good = home.create_account("good").unwrap();
    let corrupted = home.create_account("corrupted").unwrap();
    std::fs::write(
        dir.path()
            .join("accounts")
            .join(&corrupted.label)
            .join("account.json"),
        b"{",
    )
    .unwrap();

    assert_eq!(home.accounts().unwrap(), vec![good]);
    assert!(matches!(
        home.accounts_strict(),
        Err(AccountHomeError::Json(_))
    ));
    assert!(matches!(
        home.account(&corrupted.label),
        Err(AccountHomeError::Json(_))
    ));
}

#[cfg(unix)]
#[test]
fn strict_catalog_does_not_treat_a_metadata_probe_error_as_an_empty_home() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    // A symlink loop deterministically fails metadata probing, including under root.
    std::os::unix::fs::symlink("accounts", dir.path().join("accounts")).unwrap();
    assert!(
        home.accounts().unwrap().is_empty(),
        "legacy best-effort behavior"
    );
    assert!(matches!(
        home.accounts_strict(),
        Err(AccountHomeError::Io(_))
    ));
}

#[cfg(unix)]
fn file_mode(path: &std::path::Path) -> u32 {
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777
}

#[cfg(unix)]
fn loosen_to_umask_default(path: &std::path::Path) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
}

#[cfg(unix)]
#[test]
fn account_records_and_key_security_markers_are_written_owner_only() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let nsec = "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99";
    let accounts = [
        home.create_nostr_account().unwrap(),
        home.create_account("labelled").unwrap(),
        // Idempotent labelled-account import path.
        home.import_account_idempotent("agent", nsec).unwrap(),
        home.add_external_signer_account(&nostr::prelude::Keys::generate().public_key().to_hex())
            .unwrap(),
        home.add_public_account(&nostr::prelude::Keys::generate().public_key().to_hex())
            .unwrap(),
    ];
    for account in &accounts {
        let account_dir = home.account_dir(&account.label);
        assert_eq!(file_mode(&account_dir), 0o700);
        assert_eq!(file_mode(&account_dir.join("account.json")), 0o600);
    }

    home.mark_key_handled_insecurely("agent").unwrap();

    assert_eq!(
        file_mode(&home.account_dir("agent").join("key-security.json")),
        0o600
    );
}

/// Builds before mdk#2569 wrote both records at the process umask.
#[cfg(unix)]
#[test]
fn reading_legacy_umask_records_tightens_them_owner_only() {
    use nostr::nips::nip19::ToBech32;

    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let labelled = home.create_account("labelled").unwrap();
    let generated = home.create_nostr_account().unwrap();
    home.mark_key_handled_insecurely("labelled").unwrap();
    let listed = home.accounts().unwrap();
    let record = |label: &str| home.account_dir(label).join("account.json");
    let marker = home.account_dir("labelled").join("key-security.json");
    for path in [record("labelled"), record(&generated.label), marker.clone()] {
        loosen_to_umask_default(&path);
    }

    assert_eq!(home.accounts().unwrap(), listed);
    assert_eq!(file_mode(&record("labelled")), 0o600);
    assert_eq!(file_mode(&record(&generated.label)), 0o600);

    loosen_to_umask_default(&record("labelled"));
    assert_eq!(home.account("labelled").unwrap(), labelled);
    assert_eq!(file_mode(&record("labelled")), 0o600);

    loosen_to_umask_default(&record(&generated.label));
    let npub = nostr::prelude::PublicKey::from_hex(&generated.account_id_hex)
        .unwrap()
        .to_bech32()
        .unwrap();
    assert_eq!(home.account(&npub).unwrap(), generated);
    assert_eq!(file_mode(&record(&generated.label)), 0o600);

    assert_eq!(home.key_security_byte("labelled").unwrap(), 0x00);
    assert_eq!(file_mode(&marker), 0o600);
}

/// The no-follow tightening cannot reach a symlinked record, so reading it
/// fails instead of skipping the tightening; the best-effort catalog skips
/// and reports it like any other unreadable record.
#[cfg(unix)]
#[test]
fn untightenable_account_record_fails_the_read() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let good = home.create_account("good").unwrap();
    home.create_account("linked").unwrap();
    let record = home.account_dir("linked").join("account.json");
    let target = dir.path().join("elsewhere.json");
    std::fs::rename(&record, &target).unwrap();
    loosen_to_umask_default(&target);
    std::os::unix::fs::symlink(&target, &record).unwrap();

    assert_eq!(home.accounts().unwrap(), vec![good]);
    assert!(matches!(
        home.accounts_strict(),
        Err(AccountHomeError::Io(_))
    ));
    assert!(matches!(
        home.account("linked"),
        Err(AccountHomeError::Io(_))
    ));
    assert_eq!(file_mode(&target), 0o644);
}

#[test]
fn account_home_rejects_path_like_labels() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let nsec = "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99";
    let secret_hex = nostr::prelude::Keys::generate()
        .secret_key()
        .to_secret_hex();

    assert!(matches!(
        home.import_account("../alice", &secret_hex),
        Err(AccountHomeError::InvalidAccountLabel(label)) if label == "../alice"
    ));
    assert!(!dir.path().join("accounts").join("../alice").exists());
    home.import_nostr_account(nsec).unwrap();
    assert!(matches!(
        home.import_nostr_account(nsec),
        Err(AccountHomeError::AccountExists(_))
    ));
}

#[test]
fn account_home_rejects_windows_drive_relative_labels() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let secret_hex = nostr::prelude::Keys::generate()
        .secret_key()
        .to_secret_hex();

    assert!(matches!(
        home.import_account("C:evil", &secret_hex),
        Err(AccountHomeError::InvalidAccountLabel(label)) if label == "C:evil"
    ));
    assert!(!dir.path().join("accounts").join("C:evil").exists());
}

#[test]
fn account_home_rejects_control_characters_in_labels() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let secret_hex = nostr::prelude::Keys::generate()
        .secret_key()
        .to_secret_hex();

    for label in ["evil\nlabel", "evil\rlabel", "evil\u{1b}[2Klabel"] {
        assert!(matches!(
            home.import_account(label, &secret_hex),
            Err(AccountHomeError::InvalidAccountLabel(rejected)) if rejected == label
        ));
        assert!(!dir.path().join("accounts").join(label).exists());
    }
}

#[test]
fn account_home_can_derive_identity_before_importing_secret() {
    let nsec = "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99";

    let account_id = AccountHome::account_id_for_secret(nsec).unwrap();

    assert_eq!(account_id.len(), 64);
}

#[test]
fn account_home_can_store_public_nostr_identity_without_secret() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let public_key = "0000000000000000000000000000000000000000000000000000000000000001";

    let account = home.add_public_account(public_key).unwrap();

    assert_eq!(account.account_id_hex.len(), 64);
    assert!(!account.local_signing);
    assert_eq!(home.account(public_key).unwrap(), account);
    assert!(matches!(
        home.load_signing_keys(public_key),
        Err(AccountHomeError::SecretNotFound(_))
    ));
}

#[test]
fn account_home_can_store_external_signer_identity_without_secret() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let public_key = nostr::prelude::Keys::generate().public_key().to_hex();

    let account = home.add_external_signer_account(&public_key).unwrap();

    assert_eq!(account.account_id_hex, public_key);
    assert!(!account.local_signing);
    assert!(account.external_signing);
    assert!(account.can_sign());
    assert!(account.is_active_signing());
    assert!(!account.is_active_local_signing());
    assert_eq!(home.account(&public_key).unwrap(), account);
    assert!(matches!(
        home.load_signing_keys(&public_key),
        Err(AccountHomeError::SecretNotFound(_))
    ));
}

#[test]
fn account_home_upgrades_public_identity_to_external_signer_identity() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let public_key = nostr::prelude::Keys::generate().public_key().to_hex();
    let public = home.add_public_account(&public_key).unwrap();

    let external = home.add_external_signer_account(&public_key).unwrap();

    assert_eq!(external.account_id_hex, public.account_id_hex);
    assert!(!external.local_signing);
    assert!(external.external_signing);
    assert_eq!(home.accounts().unwrap(), vec![external]);
}

#[test]
fn concurrent_external_signer_mutations_report_one_owner() {
    use marmot_account::ExternalSetupOrigin::{Created, Existing, Promoted};

    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    for expected in [Created, Promoted] {
        let id = nostr::prelude::Keys::generate().public_key().to_hex();
        let before = (expected == Promoted).then(|| home.add_public_account(&id).unwrap());
        let ready = std::sync::Barrier::new(2);
        let attempt = || {
            let observed = home.account(&id).ok();
            ready.wait();
            let outcome = home.add_external_signer_account_with_origin(&id).unwrap();
            (observed, outcome)
        };
        let ((first_read, (first, first_origin)), (second_read, (second, second_origin))) =
            std::thread::scope(|scope| {
                let other = scope.spawn(attempt);
                (attempt(), other.join().unwrap())
            });

        assert_eq!(first_read, before);
        assert_eq!(second_read, before);
        assert!(
            (first_origin, second_origin) == (expected, Existing)
                || (first_origin, second_origin) == (Existing, expected),
            "expected one {expected:?} and one adoption, got {first_origin:?} and {second_origin:?}"
        );
        let stored = home.account(&id).unwrap();
        assert!(stored.external_signing);
        assert_eq!(first, stored);
        assert_eq!(second, stored);
    }
}

#[test]
fn external_db_key_restore() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemorySecretStore::default());
    let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
    let user = nostr::prelude::Keys::parse(&"01".repeat(32)).unwrap();
    let account = home
        .add_external_signer_account(&user.public_key().to_hex())
        .unwrap();
    let secret = home
        .external_database_secret(&account.label, ExternalSecretMode::Create)
        .unwrap();
    assert_ne!(&*secret, user.secret_key().as_secret_bytes());
    assert_eq!(home.accounts().unwrap(), vec![account.clone()]);
    assert!(matches!(
        home.load_signing_keys(&account.label),
        Err(AccountHomeError::SecretNotFound(_))
    ));
    assert!(
        !home
            .account_dir(&account.label)
            .join(marmot_account::EXTERNAL_SQLCIPHER_SECRET_FILE)
            .exists()
    );
    let reopened = AccountHome::open_with_secret_store(dir.path(), store.clone());
    assert_eq!(
        *reopened
            .external_database_secret(&account.label, ExternalSecretMode::Existing)
            .unwrap(),
        *secret
    );
    reopened.remove_account(&account.label).unwrap();
    assert!(store.keys.lock().unwrap().is_empty());
}

fn nip46_record(user: &nostr::prelude::Keys, client: &nostr::prelude::Keys) -> Nip46SessionRecord {
    Nip46SessionRecord {
        version: 1,
        user_public_key: user.public_key().to_hex(),
        remote_signer_public_key: nostr::prelude::Keys::generate().public_key().to_hex(),
        client_public_key: client.public_key().to_hex(),
        relays: vec!["wss://signer.example".into()],
        name: "Marmot".into(),
        permission_version: 1,
        permissions: vec!["get_public_key".into(), "sign_event:443".into()],
    }
}

#[test]
fn nip46_secret_isolation() {
    let dir = tempfile::tempdir().unwrap();
    let user = nostr::prelude::Keys::generate();
    let client = nostr::prelude::Keys::generate();
    let home = AccountHome::open(dir.path());
    let local = home
        .import_account("local-user", &user.secret_key().to_secret_hex())
        .unwrap();
    let account = home
        .add_external_signer_account(&user.public_key().to_hex())
        .unwrap();
    let record = nip46_record(&user, &client);
    assert!(home.load_nip46_session(&account.label).unwrap().is_none());
    let database = home
        .external_database_secret(&account.label, ExternalSecretMode::Create)
        .unwrap();
    home.store_nip46_session(&account.label, &client, &record)
        .unwrap();
    let metadata = home.account_dir(&account.label).join(".nip46-session.json");
    let raw = std::fs::read_to_string(&metadata).unwrap();
    assert!(!raw.contains(&client.secret_key().to_secret_hex()));
    assert!(!raw.contains(&user.secret_key().to_secret_hex()));
    let json: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(json["client_public_key"], client.public_key().to_hex());
    assert_eq!(
        json["permissions"],
        serde_json::json!(["get_public_key", "sign_event:443"])
    );
    assert!(json.get("secret_key_hex").is_none());
    assert!(json.get("uri").is_none());
    #[cfg(unix)]
    {
        assert_eq!(
            std::fs::metadata(&metadata).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(home.account_dir(&account.label))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        let secret = dir
            .path()
            .join("accounts/.nip46-client")
            .join(&account.label)
            .join("secret.json");
        assert_eq!(
            std::fs::metadata(secret).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    drop(home);
    let reopened = AccountHome::open(dir.path());
    let (restored, metadata_record) = reopened
        .load_nip46_session(&account.label)
        .unwrap()
        .unwrap();
    assert_eq!(restored.secret_key(), client.secret_key());
    assert_eq!(metadata_record, record);
    assert_ne!(&*database, client.secret_key().as_secret_bytes());
    assert!(matches!(
        reopened.load_signing_keys(&account.label),
        Err(AccountHomeError::SecretNotFound(_))
    ));
    reopened
        .remove_nip46_session(&account.label, Nip46Removal::IncludingOrphaned)
        .unwrap();
    reopened
        .remove_nip46_session(&account.label, Nip46Removal::IncludingOrphaned)
        .unwrap();
    assert!(
        reopened
            .load_nip46_session(&account.label)
            .unwrap()
            .is_none()
    );
    assert!(
        !dir.path()
            .join("accounts/.nip46-client")
            .join(&account.label)
            .join("secret.json")
            .exists()
    );
    assert_eq!(
        reopened
            .load_signing_keys(&local.label)
            .unwrap()
            .secret_key(),
        user.secret_key()
    );
    assert_eq!(
        *reopened
            .external_database_secret(&account.label, ExternalSecretMode::Existing)
            .unwrap(),
        *database
    );
    reopened
        .store_nip46_session(&account.label, &client, &record)
        .unwrap();
    reopened.remove_account(&account.label).unwrap();
    assert!(!metadata.exists());
    assert!(
        !dir.path()
            .join("accounts/.nip46-client")
            .join(&account.label)
            .join("secret.json")
            .exists()
    );
    assert_eq!(
        reopened
            .load_signing_keys(&local.label)
            .unwrap()
            .secret_key(),
        user.secret_key()
    );
}

#[test]
fn nip46_interrupted_store() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemorySecretStore::default());
    let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
    let user = nostr::prelude::Keys::generate();
    let client = nostr::prelude::Keys::generate();
    let account = home
        .add_external_signer_account(&user.public_key().to_hex())
        .unwrap();
    let record = nip46_record(&user, &client);
    store.interrupt_after_write.store(true, Ordering::SeqCst);
    let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        home.store_nip46_session(&account.label, &client, &record)
            .unwrap();
    }));
    assert!(interrupted.is_err());
    let reopened = AccountHome::open_with_secret_store(dir.path(), store.clone());
    let (restored, metadata) = reopened
        .load_nip46_session(&account.label)
        .unwrap()
        .expect("completed vault write must remain discoverable");
    assert_eq!(restored.secret_key(), client.secret_key());
    assert_eq!(metadata, record);
    reopened
        .remove_nip46_session(&account.label, Nip46Removal::IncludingOrphaned)
        .unwrap();
    assert!(store.keys.lock().unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn nip46_atomic_metadata() {
    use std::io::Read;
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let user = nostr::prelude::Keys::generate();
    let client = nostr::prelude::Keys::generate();
    let account = home
        .add_external_signer_account(&user.public_key().to_hex())
        .unwrap();
    let mut record = nip46_record(&user, &client);
    home.store_nip46_session(&account.label, &client, &record)
        .unwrap();
    let mut reader =
        std::fs::File::open(home.account_dir(&account.label).join(".nip46-session.json")).unwrap();
    record.name = "Updated".into();
    home.store_nip46_session(&account.label, &client, &record)
        .unwrap();
    let mut old = String::new();
    reader.read_to_string(&mut old).unwrap();
    assert_eq!(
        serde_json::from_str::<Nip46SessionRecord>(&old)
            .unwrap()
            .name,
        "Marmot"
    );
    assert_eq!(
        home.load_nip46_session(&account.label)
            .unwrap()
            .unwrap()
            .1
            .name,
        "Updated"
    );
}

#[test]
fn nip46_metadata_only_repair() {
    for replace_pairing in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(MemorySecretStore::default());
        let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
        let user = nostr::prelude::Keys::generate();
        let client = nostr::prelude::Keys::generate();
        let account = home
            .add_external_signer_account(&user.public_key().to_hex())
            .unwrap();
        let record = nip46_record(&user, &client);
        store.interrupt_before_write.store(true, Ordering::SeqCst);
        let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            home.store_nip46_session(&account.label, &client, &record)
                .unwrap();
        }));
        assert!(interrupted.is_err());
        drop(home);
        store.interrupt_before_write.store(false, Ordering::SeqCst);
        let reopened = AccountHome::open_with_secret_store(dir.path(), store.clone());
        assert!(matches!(
            reopened.load_nip46_session(&account.label),
            Err(AccountHomeError::SecretNotFound(_))
        ));
        assert!(store.keys.lock().unwrap().is_empty());
        let path = reopened
            .account_dir(&account.label)
            .join(".nip46-session.json");
        let before = std::fs::read(&path).unwrap();
        let (supplied, pairing) = if replace_pairing {
            let supplied = nostr::prelude::Keys::generate();
            let pairing = nip46_record(&user, &supplied);
            (supplied, pairing)
        } else {
            (client, record)
        };
        *store.load_error.lock().unwrap() = Some(AccountHomeError::SecretStore(
            "injected locked vault".into(),
        ));
        assert!(matches!(
            reopened.store_nip46_session(&account.label, &supplied, &pairing),
            Err(AccountHomeError::SecretStore(_))
        ));
        assert!(store.keys.lock().unwrap().is_empty());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        reopened
            .store_nip46_session(&account.label, &supplied, &pairing)
            .unwrap();
        drop(reopened);
        let restored_home = AccountHome::open_with_secret_store(dir.path(), store);
        let (restored, metadata) = restored_home
            .load_nip46_session(&account.label)
            .unwrap()
            .unwrap();
        assert_eq!(restored.secret_key(), supplied.secret_key());
        assert_eq!(metadata, pairing);
    }
}

#[test]
fn nip46_false_absence_guard() {
    enum CredentialState {
        Present,
        Locked,
        Unavailable,
        Malformed,
    }

    for state in [
        CredentialState::Present,
        CredentialState::Locked,
        CredentialState::Unavailable,
        CredentialState::Malformed,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(MemorySecretStore::default());
        let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
        let user = nostr::prelude::Keys::generate();
        let client = nostr::prelude::Keys::generate();
        let account = home
            .add_external_signer_account(&user.public_key().to_hex())
            .unwrap();
        let record = nip46_record(&user, &client);
        home.store_nip46_session(&account.label, &client, &record)
            .unwrap();
        let path = home.account_dir(&account.label).join(".nip46-session.json");
        let before = std::fs::read(&path).unwrap();
        store.hide_presence.store(true, Ordering::SeqCst);
        match state {
            CredentialState::Present => {}
            CredentialState::Locked => {
                *store.load_error.lock().unwrap() = Some(AccountHomeError::SecretStore(
                    "injected locked vault".into(),
                ));
            }
            CredentialState::Unavailable => {
                *store.load_error.lock().unwrap() = Some(AccountHomeError::SecretStoreUnavailable(
                    "injected unavailable vault".into(),
                ));
            }
            CredentialState::Malformed => {
                let label = format!(".nip46-client/{}", account.label);
                store.keys.lock().unwrap().insert(label, "not-a-key".into());
            }
        }
        let secrets_before = store.keys.lock().unwrap().clone();
        let replacement = nostr::prelude::Keys::generate();
        let pairing = nip46_record(&user, &replacement);
        let result = home.store_nip46_session(&account.label, &replacement, &pairing);
        match state {
            CredentialState::Present => {
                assert!(matches!(result, Err(AccountHomeError::AccountIdMismatch)));
            }
            CredentialState::Locked => {
                assert!(matches!(result, Err(AccountHomeError::SecretStore(_))));
            }
            CredentialState::Unavailable => {
                assert!(matches!(
                    result,
                    Err(AccountHomeError::SecretStoreUnavailable(_))
                ));
            }
            CredentialState::Malformed => {
                assert!(matches!(result, Err(AccountHomeError::InvalidSecretKey)));
            }
        }
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(*store.keys.lock().unwrap(), secrets_before);
        drop(home);
        let reopened = AccountHome::open_with_secret_store(dir.path(), store);
        if matches!(state, CredentialState::Malformed) {
            assert!(matches!(
                reopened.load_nip46_session(&account.label),
                Err(AccountHomeError::InvalidSecretKey)
            ));
        } else {
            let (restored, metadata) = reopened
                .load_nip46_session(&account.label)
                .unwrap()
                .unwrap();
            assert_eq!(restored.secret_key(), client.secret_key());
            assert_eq!(metadata, record);
        }
    }
}

#[test]
fn nip46_keychain_isolation() {
    install_mock_keyring();
    let dir = tempfile::tempdir().unwrap();
    let service = format!("mdk-nip46-{}", dir.path().display());
    let user = nostr::prelude::Keys::generate();
    let client = nostr::prelude::Keys::generate();
    let home = AccountHome::open_with_keychain(dir.path(), &service).unwrap();
    let local = home
        .import_account("local-user", &user.secret_key().to_secret_hex())
        .unwrap();
    let account = home
        .add_external_signer_account(&user.public_key().to_hex())
        .unwrap();
    let database = home
        .external_database_secret(&account.label, ExternalSecretMode::Create)
        .unwrap();
    home.store_nip46_session(&account.label, &client, &nip46_record(&user, &client))
        .unwrap();
    drop(home);
    let reopened = AccountHome::open_with_keychain(dir.path(), service).unwrap();
    assert_eq!(
        reopened
            .load_nip46_session(&account.label)
            .unwrap()
            .unwrap()
            .0
            .secret_key(),
        client.secret_key()
    );
    assert!(
        !reopened
            .account_dir(&account.label)
            .join("secret.json")
            .exists()
    );
    assert!(!dir.path().join("accounts/.nip46-client").exists());
    reopened
        .remove_nip46_session(&account.label, Nip46Removal::IncludingOrphaned)
        .unwrap();
    assert_eq!(
        reopened
            .load_signing_keys(&local.label)
            .unwrap()
            .secret_key(),
        user.secret_key()
    );
    assert_eq!(
        *reopened
            .external_database_secret(&account.label, ExternalSecretMode::Existing)
            .unwrap(),
        *database
    );
    reopened.remove_account(&account.label).unwrap();
    reopened.remove_account(&local.label).unwrap();
}

#[test]
fn nip46_metadata_remove_failure() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemorySecretStore::default());
    let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
    let user = nostr::prelude::Keys::generate();
    let client = nostr::prelude::Keys::generate();
    let account = home
        .add_external_signer_account(&user.public_key().to_hex())
        .unwrap();
    let record = nip46_record(&user, &client);
    home.store_nip46_session(&account.label, &client, &record)
        .unwrap();
    let removing = home
        .account_dir(&account.label)
        .join(".nip46-session-removing.json");
    std::fs::create_dir(&removing).unwrap();
    let error = home
        .remove_nip46_session(&account.label, Nip46Removal::IncludingOrphaned)
        .unwrap_err();
    assert!(matches!(error, AccountHomeError::Io(error)
        if matches!(error.kind(), std::io::ErrorKind::IsADirectory | std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AlreadyExists)));
    assert_eq!(
        store.keys.lock().unwrap().values().next().unwrap(),
        &client.secret_key().to_secret_hex()
    );
    std::fs::remove_dir(removing).unwrap();
    assert_eq!(
        home.load_nip46_session(&account.label).unwrap().unwrap().1,
        record
    );
    home.remove_nip46_session(&account.label, Nip46Removal::IncludingOrphaned)
        .unwrap();
    assert!(store.keys.lock().unwrap().is_empty());
}

#[test]
fn nip46_invalid_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemorySecretStore::default());
    let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
    let user = nostr::prelude::Keys::generate();
    let client = nostr::prelude::Keys::generate();
    let account = home
        .add_external_signer_account(&user.public_key().to_hex())
        .unwrap();
    let record = nip46_record(&user, &client);
    let other = nostr::prelude::Keys::generate();
    let mut wrong = record.clone();
    wrong.user_public_key = other.public_key().to_hex();
    assert!(matches!(
        home.store_nip46_session(&account.label, &client, &wrong),
        Err(AccountHomeError::AccountIdMismatch)
    ));
    assert!(matches!(
        home.store_nip46_session(&account.label, &other, &record),
        Err(AccountHomeError::AccountIdMismatch)
    ));
    let public = home
        .add_public_account(&other.public_key().to_hex())
        .unwrap();
    assert!(matches!(
        home.store_nip46_session(&public.label, &client, &record),
        Err(AccountHomeError::InvalidSecretKey)
    ));
    let local = home
        .import_account("local", &other.secret_key().to_secret_hex())
        .unwrap();
    assert!(matches!(
        home.store_nip46_session(&local.label, &client, &record),
        Err(AccountHomeError::InvalidSecretKey)
    ));
    for case in 0..9 {
        let mut invalid = record.clone();
        match case {
            0 => invalid.version = 2,
            1 => invalid.permission_version = 0,
            2 => invalid.relays.clear(),
            3 => invalid.relays = vec!["wss://relay.example".into(); 17],
            4 => invalid.relays = vec!["not-a-relay".into()],
            5 => invalid.name = "x".repeat(257),
            6 => invalid.permissions = vec!["get_public_key".into(); 65],
            7 => invalid.permissions = vec!["x".repeat(257)],
            _ => invalid.name = "bad\nname".into(),
        }
        assert!(
            matches!(home.store_nip46_session(&account.label, &client, &invalid), Err(AccountHomeError::Io(error)) if error.kind() == std::io::ErrorKind::InvalidData),
            "case {case}"
        );
    }
    assert_eq!(
        store.keys.lock().unwrap().len(),
        1,
        "only the unrelated local key exists"
    );
    home.store_nip46_session(&account.label, &client, &record)
        .unwrap();
    let replacement = nip46_record(&user, &other);
    assert!(matches!(
        home.store_nip46_session(&account.label, &other, &replacement),
        Err(AccountHomeError::AccountIdMismatch)
    ));
    assert_eq!(
        home.load_nip46_session(&account.label)
            .unwrap()
            .unwrap()
            .0
            .secret_key(),
        client.secret_key()
    );
}

#[test]
fn nip46_corrupt_storage() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemorySecretStore::default());
    let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
    let user = nostr::prelude::Keys::generate();
    let client = nostr::prelude::Keys::generate();
    let account = home
        .add_external_signer_account(&user.public_key().to_hex())
        .unwrap();
    let record = nip46_record(&user, &client);
    home.store_nip46_session(&account.label, &client, &record)
        .unwrap();
    let credential_label = store.keys.lock().unwrap().keys().next().unwrap().clone();
    store
        .keys
        .lock()
        .unwrap()
        .insert(credential_label.clone(), user.secret_key().to_secret_hex());
    assert!(matches!(
        home.load_nip46_session(&account.label),
        Err(AccountHomeError::AccountIdMismatch)
    ));
    store.hide_presence.store(true, Ordering::SeqCst);
    assert!(matches!(
        home.store_nip46_session(&account.label, &client, &record),
        Err(AccountHomeError::AccountIdMismatch)
    ));
    assert_eq!(
        store.keys.lock().unwrap()[&credential_label],
        user.secret_key().to_secret_hex()
    );
    store.keys.lock().unwrap().remove(&credential_label);
    assert!(matches!(
        home.load_nip46_session(&account.label),
        Err(AccountHomeError::SecretNotFound(_))
    ));
    let path = home.account_dir(&account.label).join(".nip46-session.json");
    std::fs::write(&path, "{").unwrap();
    assert!(matches!(
        home.load_nip46_session(&account.label),
        Err(AccountHomeError::Json(_))
    ));
    assert!(matches!(
        home.store_nip46_session(&account.label, &client, &record),
        Err(AccountHomeError::Json(_))
    ));
    std::fs::write(&path, vec![b' '; 128 * 1024 + 1]).unwrap();
    assert!(
        matches!(home.load_nip46_session(&account.label), Err(AccountHomeError::Io(error)) if error.kind() == std::io::ErrorKind::InvalidData)
    );
    assert!(
        matches!(home.store_nip46_session(&account.label, &client, &record), Err(AccountHomeError::Io(error)) if error.kind() == std::io::ErrorKind::InvalidData)
    );
    home.remove_nip46_session(&account.label, Nip46Removal::IncludingOrphaned)
        .unwrap();
    assert!(home.load_nip46_session(&account.label).unwrap().is_none());
}

#[test]
fn nip55_logout_without_pairing() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemorySecretStore::default());
    let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
    let user = nostr::prelude::Keys::generate();
    let account = home
        .add_external_signer_account(&user.public_key().to_hex())
        .unwrap();
    home.external_database_secret(&account.label, ExternalSecretMode::Create)
        .unwrap();
    let database_label = format!(".external-sqlcipher/{}", account.label);
    let database_secret = store.keys.lock().unwrap()[&database_label].clone();
    store.fail_lookup.store(true, Ordering::SeqCst);
    home.set_account_signed_out(&account.label, true).unwrap();
    home.remove_nip46_session(&account.label, Nip46Removal::Recorded)
        .unwrap();
    assert!(home.account(&account.label).unwrap().signed_out);
    assert_eq!(store.keys.lock().unwrap()[&database_label], database_secret);
}

#[test]
fn wipe_without_nip46_vault() {
    for signing in [0, 1, 2] {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(MemorySecretStore::default());
        let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
        let user = nostr::prelude::Keys::generate();
        let account = match signing {
            0 => home.add_public_account(&user.public_key().to_hex()),
            1 => home.add_external_signer_account(&user.public_key().to_hex()),
            _ => home.import_account("local", &user.secret_key().to_secret_hex()),
        }
        .unwrap();
        if account.external_signing {
            home.external_database_secret(&account.label, ExternalSecretMode::Create)
                .unwrap();
        }
        drop(home);
        let reopened = AccountHome::open_with_secret_store(dir.path(), store.clone());
        store.fail_lookup.store(true, Ordering::SeqCst);
        reopened.remove_account(&account.label).unwrap();
        assert!(reopened.accounts_strict().unwrap().is_empty());
        assert!(!reopened.account_dir(&account.label).exists());
        assert!(store.keys.lock().unwrap().is_empty());
    }
}

#[test]
fn nip46_orphaned_key_removal() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemorySecretStore::default());
    let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
    let user = nostr::prelude::Keys::generate();
    let client = nostr::prelude::Keys::generate();
    let account = home
        .add_external_signer_account(&user.public_key().to_hex())
        .unwrap();
    home.store_nip46_session(&account.label, &client, &nip46_record(&user, &client))
        .unwrap();
    std::fs::remove_file(home.account_dir(&account.label).join(".nip46-session.json")).unwrap();
    store.hide_presence.store(true, Ordering::SeqCst);
    let label = format!(".nip46-client/{}", account.label);
    home.remove_nip46_session(&account.label, Nip46Removal::Recorded)
        .unwrap();
    assert_eq!(
        store.keys.lock().unwrap()[&label],
        client.secret_key().to_secret_hex()
    );
    store.fail_remove.store(true, Ordering::SeqCst);
    assert!(matches!(
        home.remove_nip46_session(&account.label, Nip46Removal::IncludingOrphaned),
        Err(AccountHomeError::SecretStore(_))
    ));
    assert!(
        matches!(home.load_nip46_session(&account.label), Err(AccountHomeError::Io(error)) if error.kind() == std::io::ErrorKind::InvalidData)
    );
    store.fail_remove.store(false, Ordering::SeqCst);
    home.remove_nip46_session(&account.label, Nip46Removal::IncludingOrphaned)
        .unwrap();
    assert!(!store.keys.lock().unwrap().contains_key(&label));
    assert_eq!(home.account(&account.label).unwrap(), account);
}

#[test]
fn nip46_storage_failure_retry() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemorySecretStore::default());
    let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
    let user = nostr::prelude::Keys::generate();
    let client = nostr::prelude::Keys::generate();
    let account = home
        .add_external_signer_account(&user.public_key().to_hex())
        .unwrap();
    let record = nip46_record(&user, &client);
    store.fail_remove.store(true, Ordering::SeqCst);
    home.remove_nip46_session(&account.label, Nip46Removal::IncludingOrphaned)
        .unwrap();
    assert_eq!(home.account(&account.label).unwrap(), account);
    store.fail_remove.store(false, Ordering::SeqCst);
    store.fail_write.store(true, Ordering::SeqCst);
    assert!(matches!(
        home.store_nip46_session(&account.label, &client, &record),
        Err(AccountHomeError::SecretStore(_))
    ));
    assert!(store.keys.lock().unwrap().is_empty());
    assert!(home.load_nip46_session(&account.label).unwrap().is_none());
    store.fail_write.store(false, Ordering::SeqCst);
    home.store_nip46_session(&account.label, &client, &record)
        .unwrap();
    let database = home
        .external_database_secret(&account.label, ExternalSecretMode::Create)
        .unwrap();
    store.fail_remove.store(true, Ordering::SeqCst);
    assert!(matches!(
        home.remove_account(&account.label),
        Err(AccountHomeError::SecretStore(_))
    ));
    assert_eq!(home.account(&account.label).unwrap(), account);
    assert!(!dir.path().join(".wipe-tombstones").exists());
    assert_eq!(store.keys.lock().unwrap().len(), 2);
    assert_eq!(
        *home
            .external_database_secret(&account.label, ExternalSecretMode::Existing)
            .unwrap(),
        *database
    );
    let reopened = AccountHome::open_with_secret_store(dir.path(), store.clone());
    assert!(
        matches!(reopened.load_nip46_session(&account.label), Err(AccountHomeError::Io(error)) if error.kind() == std::io::ErrorKind::InvalidData)
    );
    store.fail_remove.store(false, Ordering::SeqCst);
    reopened
        .remove_nip46_session(&account.label, Nip46Removal::IncludingOrphaned)
        .unwrap();
    assert!(
        reopened
            .load_nip46_session(&account.label)
            .unwrap()
            .is_none()
    );
    assert_eq!(store.keys.lock().unwrap().len(), 1);
    reopened
        .store_nip46_session(&account.label, &client, &record)
        .unwrap();
    store.fail_remove_after_delete.store(true, Ordering::SeqCst);
    assert!(matches!(
        reopened.remove_nip46_session(&account.label, Nip46Removal::IncludingOrphaned),
        Err(AccountHomeError::SecretStore(_))
    ));
    assert!(
        !reopened
            .account_dir(&account.label)
            .join(".nip46-session.json")
            .exists()
    );
    assert_eq!(
        store.keys.lock().unwrap().len(),
        1,
        "only the database credential remains"
    );
    assert!(
        matches!(reopened.load_nip46_session(&account.label), Err(AccountHomeError::Io(error)) if error.kind() == std::io::ErrorKind::InvalidData)
    );
    store
        .fail_remove_after_delete
        .store(false, Ordering::SeqCst);
    assert!(
        matches!(reopened.store_nip46_session(&account.label, &client, &record), Err(AccountHomeError::Io(error)) if error.kind() == std::io::ErrorKind::InvalidData)
    );
    reopened
        .remove_nip46_session(&account.label, Nip46Removal::IncludingOrphaned)
        .unwrap();
    reopened.remove_account(&account.label).unwrap();
    assert!(store.keys.lock().unwrap().is_empty());
}

#[test]
fn external_db_key_migration() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemorySecretStore::default());
    let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
    let user = nostr::prelude::Keys::parse(&"01".repeat(32)).unwrap();
    let account = home
        .add_external_signer_account(&user.public_key().to_hex())
        .unwrap();
    let legacy = home
        .account_dir(&account.label)
        .join(marmot_account::EXTERNAL_SQLCIPHER_SECRET_FILE);
    std::fs::write(&legacy, "02".repeat(32)).unwrap();
    assert_eq!(
        *home
            .external_database_secret(&account.label, ExternalSecretMode::Existing)
            .unwrap(),
        [2; 32]
    );
    assert!(!legacy.exists());
    let reopened = AccountHome::open_with_secret_store(dir.path(), store);
    assert_eq!(
        *reopened
            .external_database_secret(&account.label, ExternalSecretMode::Existing)
            .unwrap(),
        [2; 32]
    );
}

#[test]
fn external_db_key_missing() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemorySecretStore::default());
    let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
    let user = nostr::prelude::Keys::parse(&"01".repeat(32)).unwrap();
    let account = home
        .add_external_signer_account(&user.public_key().to_hex())
        .unwrap();
    assert!(matches!(
        home.external_database_secret(&account.label, ExternalSecretMode::Existing),
        Err(AccountHomeError::SecretNotFound(_))
    ));
    assert!(store.keys.lock().unwrap().is_empty());
}

#[test]
fn account_home_rejects_external_signer_upgrade_for_local_identity() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let account = home.create_nostr_account().unwrap();

    assert!(matches!(
        home.add_external_signer_account(&account.account_id_hex),
        Err(AccountHomeError::AccountExists(existing)) if existing == account.account_id_hex
    ));
}

#[test]
fn account_home_can_use_an_injected_secret_store() {
    let dir = tempfile::tempdir().unwrap();
    let store = std::sync::Arc::new(MemorySecretStore::default());
    let home = AccountHome::open_with_secret_store(dir.path(), store.clone());

    let created = home.create_nostr_account().unwrap();

    assert!(
        !dir.path()
            .join("accounts")
            .join(&created.account_id_hex)
            .join("secret.json")
            .exists()
    );
    let reopened = AccountHome::open_with_secret_store(dir.path(), store);
    assert_eq!(
        reopened
            .load_signing_keys(&created.account_id_hex)
            .unwrap()
            .public_key()
            .to_hex(),
        created.account_id_hex
    );
}

#[test]
fn account_home_persists_reversible_sign_out_marker() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());

    let created = home.create_nostr_account().unwrap();
    assert!(!created.signed_out);
    assert!(created.is_active_local_signing());

    let signed_out = home
        .set_account_signed_out(&created.account_id_hex, true)
        .unwrap();
    assert!(signed_out.signed_out);
    assert!(!signed_out.is_active_local_signing());

    let reopened = AccountHome::open(dir.path());
    let persisted = reopened.account(&created.account_id_hex).unwrap();
    assert!(persisted.signed_out);
    assert!(!persisted.is_active_local_signing());
    assert_eq!(
        reopened
            .load_signing_keys(&created.account_id_hex)
            .unwrap()
            .public_key()
            .to_hex(),
        created.account_id_hex
    );

    let reactivated = reopened
        .set_account_signed_out(&created.account_id_hex, false)
        .unwrap();
    assert!(!reactivated.signed_out);
    assert!(reactivated.is_active_local_signing());
}

#[test]
fn account_home_persists_reversible_external_signer_sign_out_marker() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let public_key = nostr::prelude::Keys::generate().public_key().to_hex();

    let created = home.add_external_signer_account(&public_key).unwrap();
    assert!(created.external_signing);
    assert!(!created.signed_out);
    assert!(created.is_active_signing());

    let signed_out = home
        .set_account_signed_out(&created.account_id_hex, true)
        .unwrap();
    assert!(signed_out.signed_out);
    assert!(!signed_out.is_active_signing());

    let reactivated = home
        .set_account_signed_out(&created.account_id_hex, false)
        .unwrap();
    assert!(!reactivated.signed_out);
    assert!(reactivated.is_active_signing());
}

#[test]
fn account_home_deserializes_legacy_account_records_as_signed_in() {
    let account_id_hex = "00".repeat(32);
    let legacy = serde_json::json!({
        "label": "alice",
        "account_id_hex": account_id_hex,
        "local_signing": true,
    });

    let account: AccountSummary = serde_json::from_value(legacy).unwrap();
    assert!(!account.signed_out);
    assert!(account.is_active_local_signing());
}

#[test]
fn account_home_keychain_rejects_second_label_for_same_account_id() {
    install_mock_keyring();
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open_with_keychain(dir.path(), "com.marmot.test.dup-guard").unwrap();
    let secret_hex = nostr::prelude::Keys::generate()
        .secret_key()
        .to_secret_hex();

    home.import_account("label-one", &secret_hex).unwrap();

    assert!(matches!(
        home.import_account("label-two", &secret_hex),
        Err(AccountHomeError::AccountIdInUse(_))
    ));
}

#[test]
fn account_home_idempotent_import_recovers_orphaned_keychain_credential() {
    install_mock_keyring();
    let dir = tempfile::tempdir().unwrap();
    let home =
        AccountHome::open_with_keychain(dir.path(), "com.marmot.test.orphan-recovery").unwrap();
    let keys = nostr::prelude::Keys::generate();
    let secret_hex = keys.secret_key().to_secret_hex();
    let original = home.import_account("old-label", &secret_hex).unwrap();
    std::fs::remove_dir_all(home.account_dir(&original.label)).unwrap();
    assert!(home.accounts().unwrap().is_empty());

    let recovered = home
        .import_account_idempotent("agent", &secret_hex)
        .unwrap();

    assert_eq!(recovered.label, "agent");
    assert_eq!(recovered.account_id_hex, original.account_id_hex);
    assert_eq!(
        home.load_signing_keys("agent").unwrap().public_key(),
        keys.public_key()
    );
}

#[test]
fn account_home_runtime_import_does_not_capture_mismatched_keychain_credential() {
    install_mock_keyring();
    let dir = tempfile::tempdir().unwrap();
    let requested_keys = nostr::prelude::Keys::generate();
    let unrelated_keys = nostr::prelude::Keys::generate();
    let account_id = requested_keys.public_key().to_hex();
    let account = AccountSummary {
        label: account_id.clone(),
        account_id_hex: account_id.clone(),
        local_signing: true,
        external_signing: false,
        signed_out: false,
        unlinked: false,
    };
    let store =
        KeychainSecretStore::new(format!("com.marmot.test.runtime-mismatch-{account_id}")).unwrap();
    store.write_secret(&account, &unrelated_keys).unwrap();
    let home = AccountHome::open_with_secret_store(dir.path(), Arc::new(store.clone()));

    assert!(matches!(
        home.import_nostr_account_idempotent(&requested_keys.secret_key().to_secret_hex()),
        Err(AccountHomeError::AccountIdMismatch)
    ));
    assert!(home.accounts().unwrap().is_empty());
    assert_eq!(
        store.load_secret(&account).unwrap().public_key(),
        unrelated_keys.public_key()
    );
}

#[test]
fn runtime_import_resumes_only_while_durable_setup_is_incomplete() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let keys = nostr::prelude::Keys::generate();
    let secret = keys.secret_key().to_secret_hex();

    let first = home.import_nostr_account_idempotent(&secret).unwrap();
    let resumed = home.import_nostr_account_idempotent(&secret).unwrap();
    assert_eq!(resumed.account(), first.account());
    assert!(
        home.account_setup_state(&first.account().label)
            .unwrap()
            .is_some()
    );

    home.complete_account_setup(&first.account().label).unwrap();
    assert!(matches!(
        home.import_nostr_account_idempotent(&secret),
        Err(AccountHomeError::AccountExists(account))
            if account == first.account().account_id_hex
    ));
}

#[test]
fn account_home_keychain_keeps_signing_secret_when_public_twin_record_is_removed() {
    install_mock_keyring();
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open_with_keychain(dir.path(), "com.marmot.test.public-twin").unwrap();
    let keys = nostr::prelude::Keys::generate();
    let account_id = keys.public_key().to_hex();
    let secret_hex = keys.secret_key().to_secret_hex();

    home.add_public_account(&account_id).unwrap();
    home.import_account("signing", &secret_hex).unwrap();

    home.remove_account(&account_id).unwrap();
    assert_eq!(
        home.load_signing_keys("signing")
            .unwrap()
            .public_key()
            .to_hex(),
        account_id
    );

    // Removing the last signing record releases the credential, so the same
    // key can be imported again.
    home.remove_account("signing").unwrap();
    home.import_account("signing-again", &secret_hex).unwrap();
}

#[test]
fn account_home_keychain_keeps_public_twin_when_signing_record_is_removed_first() {
    install_mock_keyring();
    let dir = tempfile::tempdir().unwrap();
    let home =
        AccountHome::open_with_keychain(dir.path(), "com.marmot.test.public-twin-reverse").unwrap();
    let keys = nostr::prelude::Keys::generate();
    let account_id = keys.public_key().to_hex();
    let secret_hex = keys.secret_key().to_secret_hex();

    home.add_public_account(&account_id).unwrap();
    home.import_account("signing", &secret_hex).unwrap();

    // Remove the signing record first; the public twin is independent and
    // must still be queryable. It carries `local_signing = false` so it
    // never reaches the keychain.
    home.remove_account("signing").unwrap();
    let twin = home.account(&account_id).unwrap();
    assert_eq!(twin.account_id_hex, account_id);
    assert!(!twin.local_signing);
    assert!(matches!(
        home.load_signing_keys(&account_id),
        Err(AccountHomeError::SecretNotFound(_))
    ));
}

#[test]
fn account_home_keychain_keeps_shared_credential_for_surviving_signing_record() {
    install_mock_keyring();
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open_with_keychain(dir.path(), "com.marmot.test.legacy-twin").unwrap();
    let keys = nostr::prelude::Keys::generate();
    let account_id = keys.public_key().to_hex();

    home.import_account("label-one", &keys.secret_key().to_secret_hex())
        .unwrap();

    // Homes written before the account-id-aware duplicate guard could hold two
    // signing records sharing one keychain credential. Recreate that state.
    let twin = AccountSummary {
        label: "label-two".to_owned(),
        account_id_hex: account_id.clone(),
        local_signing: true,
        external_signing: false,
        signed_out: false,
        unlinked: false,
    };
    let twin_dir = dir.path().join("accounts").join(&twin.label);
    std::fs::create_dir_all(&twin_dir).unwrap();
    std::fs::write(
        twin_dir.join("account.json"),
        serde_json::to_vec(&twin).unwrap(),
    )
    .unwrap();

    home.remove_account("label-one").unwrap();

    assert_eq!(
        home.load_signing_keys("label-two")
            .unwrap()
            .public_key()
            .to_hex(),
        account_id
    );
}

#[test]
fn account_home_file_store_keeps_per_label_secrets_for_same_account_id() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let keys = nostr::prelude::Keys::generate();
    let secret_hex = keys.secret_key().to_secret_hex();

    // Label-keyed stores hold one secret per label, so the same key may be
    // imported under two labels and each record stays independently removable.
    home.import_account("label-one", &secret_hex).unwrap();
    home.import_account("label-two", &secret_hex).unwrap();

    home.remove_account("label-one").unwrap();

    assert_eq!(
        home.load_signing_keys("label-two")
            .unwrap()
            .public_key()
            .to_hex(),
        keys.public_key().to_hex()
    );
}

#[cfg(unix)]
#[test]
fn account_home_scrubs_tombstoned_local_secret_before_failed_recursive_delete() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let account = home.create_account("wipe-secret").unwrap();
    let account_dir = dir.path().join("accounts").join(&account.label);
    let secret_path = account_dir.join("secret.json");
    assert!(secret_path.exists());

    // Force tombstone deletion to fail after `remove_account` has renamed the
    // live account out of `accounts/`, letting the test inspect the tombstone.
    let stubborn_dir = account_dir.join("stubborn");
    std::fs::create_dir(&stubborn_dir).unwrap();
    let mut permissions = std::fs::metadata(&stubborn_dir).unwrap().permissions();
    permissions.set_mode(0o000);
    std::fs::set_permissions(&stubborn_dir, permissions).unwrap();

    home.remove_account(&account.label).unwrap();

    let tombstone_root = dir.path().join(".wipe-tombstones");
    let tombstones: Vec<_> = std::fs::read_dir(&tombstone_root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(tombstones.len(), 1);
    assert!(!dir.path().join("accounts").join(&account.label).exists());
    assert!(!tombstones[0].join("secret.json").exists());

    // Restore permissions so the tempdir cleanup can remove the tombstone.
    let stubborn_tombstone = tombstones[0].join("stubborn");
    let mut permissions = std::fs::metadata(&stubborn_tombstone)
        .unwrap()
        .permissions();
    permissions.set_mode(0o700);
    std::fs::set_permissions(&stubborn_tombstone, permissions).unwrap();
    std::fs::remove_dir_all(&tombstone_root).unwrap();
}

#[test]
fn account_home_reveal_nsec_round_trips_to_stored_account_id() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let nsec = "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99";

    let imported = home.import_nostr_account(nsec).unwrap();

    let revealed: Zeroizing<String> = home.reveal_nsec(&imported.account_id_hex).unwrap();
    assert_eq!(revealed.len(), 63);
    assert!(revealed.starts_with("nsec1"));
    // The revealed nsec parses back to the same public key as the account id.
    assert_eq!(
        nostr::prelude::Keys::parse(revealed.as_str())
            .unwrap()
            .public_key()
            .to_hex(),
        imported.account_id_hex
    );
}

#[test]
fn account_home_key_security_byte_defaults_secure_and_flips_after_reveal() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());

    let created = home.create_nostr_account().unwrap();

    // No reveal yet: NIP-49 status is unknown/untracked by default.
    assert_eq!(
        home.key_security_byte(&created.account_id_hex).unwrap(),
        0x02
    );

    home.reveal_nsec(&created.account_id_hex).unwrap();
    assert_eq!(
        home.key_security_byte(&created.account_id_hex).unwrap(),
        0x00
    );

    // The marker is persisted: a fresh home at the same root still reads 0x00.
    let reopened = AccountHome::open(dir.path());
    assert_eq!(
        reopened.key_security_byte(&created.account_id_hex).unwrap(),
        0x00
    );
}

#[test]
fn account_home_reveal_nsec_rejects_unknown_account() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());

    assert!(matches!(
        home.reveal_nsec("does-not-exist"),
        Err(AccountHomeError::UnknownAccount(_))
    ));
}

#[test]
fn account_home_reveal_nsec_rejects_public_only_account() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let public_key = "0000000000000000000000000000000000000000000000000000000000000001";

    home.add_public_account(public_key).unwrap();

    assert!(matches!(
        home.reveal_nsec(public_key),
        Err(AccountHomeError::SecretNotFound(_))
    ));
}

#[test]
fn account_home_exports_nip49_encrypted_secret_without_marking_key_insecure() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let nsec = "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99";

    let imported = home.import_nostr_account(nsec).unwrap();

    let ncryptsec = home
        .export_encrypted_secret_key(&imported.account_id_hex, "test123")
        .unwrap();

    assert!(ncryptsec.starts_with("ncryptsec1"));
    let encrypted = EncryptedSecretKey::from_bech32(&ncryptsec).unwrap();
    assert_eq!(encrypted.log_n(), 18);
    assert_eq!(encrypted.key_security(), KeySecurity::Unknown);
    let decrypted = encrypted.decrypt("test123").unwrap();
    assert_eq!(
        decrypted.to_secret_hex(),
        home.load_signing_keys(&imported.account_id_hex)
            .unwrap()
            .secret_key()
            .to_secret_hex()
    );
    // Encrypted export does not reveal the raw key, so the NIP-49 security byte
    // remains "unknown/untracked" instead of being downgraded to weak.
    assert_eq!(
        home.key_security_byte(&imported.account_id_hex).unwrap(),
        0x02
    );
}

#[test]
fn account_home_nip49_export_uses_persisted_weak_security_after_raw_reveal() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let created = home.create_nostr_account().unwrap();

    home.reveal_nsec(&created.account_id_hex).unwrap();

    let ncryptsec = home
        .export_encrypted_secret_key(&created.account_id_hex, "test123")
        .unwrap();

    let encrypted = EncryptedSecretKey::from_bech32(&ncryptsec).unwrap();
    assert_eq!(encrypted.key_security(), KeySecurity::Weak);
    assert_eq!(
        home.key_security_byte(&created.account_id_hex).unwrap(),
        0x00
    );
}

#[test]
fn account_home_nip49_export_rejects_empty_passphrase() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let created = home.create_nostr_account().unwrap();

    assert!(matches!(
        home.export_encrypted_secret_key(&created.account_id_hex, ""),
        Err(AccountHomeError::EmptyPassphrase)
    ));
}

#[test]
fn account_home_nip49_export_rejects_public_only_account() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let public_key = "0000000000000000000000000000000000000000000000000000000000000001";

    home.add_public_account(public_key).unwrap();

    assert!(matches!(
        home.export_encrypted_secret_key(public_key, "test123"),
        Err(AccountHomeError::SecretNotFound(_))
    ));
}

#[derive(Default)]
struct MemorySecretStore {
    keys: Mutex<HashMap<String, String>>,
    account_id_keyed: AtomicBool,
    fail_account_id_lookup: AtomicBool,
    fail_lookup: AtomicBool,
    hide_presence: AtomicBool,
    load_error: Mutex<Option<AccountHomeError>>,
    fail_write: AtomicBool,
    /// Like a real store that rejects the write: nothing is stored.
    reject_write: AtomicBool,
    interrupt_before_write: AtomicBool,
    interrupt_after_write: AtomicBool,
    fail_remove: AtomicBool,
    fail_remove_after_delete: AtomicBool,
    fail_remove_keys: Mutex<HashSet<String>>,
    remove_calls: Mutex<Vec<String>>,
}

impl AccountSecretStore for MemorySecretStore {
    fn has_secret_for_label(&self, label: &str) -> AccountHomeResult<bool> {
        if self.fail_lookup.load(Ordering::SeqCst) {
            return Err(AccountHomeError::SecretStore(
                "injected locked vault".into(),
            ));
        }
        if self.account_id_keyed.load(Ordering::SeqCst) {
            return Ok(false);
        }
        Ok(!self.hide_presence.load(Ordering::SeqCst)
            && self.keys.lock().unwrap().contains_key(label))
    }

    fn has_secret_for_account_id(&self, account_id_hex: &str) -> AccountHomeResult<bool> {
        if !self.account_id_keyed.load(Ordering::SeqCst) {
            return Ok(false);
        }
        if self.fail_account_id_lookup.load(Ordering::SeqCst) {
            return Err(AccountHomeError::SecretStore(
                "injected account-id lookup failure".into(),
            ));
        }
        Ok(!self.hide_presence.load(Ordering::SeqCst)
            && self.keys.lock().unwrap().contains_key(account_id_hex))
    }

    fn write_secret(
        &self,
        account: &marmot_account::AccountSummary,
        keys: &nostr::prelude::Keys,
    ) -> AccountHomeResult<()> {
        assert!(
            !self.interrupt_before_write.load(Ordering::SeqCst),
            "interrupted before vault write"
        );
        if self.reject_write.load(Ordering::SeqCst) {
            return Err(AccountHomeError::SecretStore(
                "injected write rejection".into(),
            ));
        }
        let key = if self.account_id_keyed.load(Ordering::SeqCst) {
            account.account_id_hex.clone()
        } else {
            account.label.clone()
        };
        self.keys
            .lock()
            .unwrap()
            .insert(key, keys.secret_key().to_secret_hex());
        if self.fail_write.load(Ordering::SeqCst) {
            return Err(AccountHomeError::SecretStore(
                "injected write failure".into(),
            ));
        }
        assert!(
            !self.interrupt_after_write.load(Ordering::SeqCst),
            "interrupted after vault write"
        );
        Ok(())
    }

    fn load_secret(
        &self,
        account: &marmot_account::AccountSummary,
    ) -> AccountHomeResult<nostr::prelude::Keys> {
        if let Some(error) = self.load_error.lock().unwrap().take() {
            return Err(error);
        }
        let lookup_key = if self.account_id_keyed.load(Ordering::SeqCst) {
            &account.account_id_hex
        } else {
            &account.label
        };
        let secret = self
            .keys
            .lock()
            .unwrap()
            .get(lookup_key)
            .ok_or_else(|| AccountHomeError::SecretNotFound(lookup_key.clone()))?
            .clone();
        nostr::prelude::Keys::parse(&secret).map_err(|_| AccountHomeError::InvalidSecretKey)
    }

    fn write_raw_secret(
        &self,
        account: &marmot_account::AccountSummary,
        secret: &[u8; 32],
    ) -> AccountHomeResult<()> {
        assert!(
            !self.interrupt_before_write.load(Ordering::SeqCst),
            "interrupted before vault write"
        );
        if self.reject_write.load(Ordering::SeqCst) {
            return Err(AccountHomeError::SecretStore(
                "injected write rejection".into(),
            ));
        }
        let key = if self.account_id_keyed.load(Ordering::SeqCst) {
            account.account_id_hex.clone()
        } else {
            account.label.clone()
        };
        self.keys.lock().unwrap().insert(key, hex::encode(secret));
        if self.fail_write.load(Ordering::SeqCst) {
            return Err(AccountHomeError::SecretStore(
                "injected write failure".into(),
            ));
        }
        assert!(
            !self.interrupt_after_write.load(Ordering::SeqCst),
            "interrupted after vault write"
        );
        Ok(())
    }

    fn load_raw_secret(
        &self,
        account: &marmot_account::AccountSummary,
    ) -> AccountHomeResult<zeroize::Zeroizing<[u8; 32]>> {
        if let Some(error) = self.load_error.lock().unwrap().take() {
            return Err(error);
        }
        let lookup_key = if self.account_id_keyed.load(Ordering::SeqCst) {
            &account.account_id_hex
        } else {
            &account.label
        };
        let secret = self
            .keys
            .lock()
            .unwrap()
            .get(lookup_key)
            .ok_or_else(|| AccountHomeError::SecretNotFound(lookup_key.clone()))?
            .clone();
        if secret.trim().len() != 64 {
            return Err(AccountHomeError::InvalidSecretKey);
        }
        let mut raw = zeroize::Zeroizing::new([0_u8; 32]);
        hex::decode_to_slice(secret.trim(), &mut *raw)
            .map_err(|_| AccountHomeError::InvalidSecretKey)?;
        Ok(raw)
    }

    fn remove_secret(&self, account: &marmot_account::AccountSummary) -> AccountHomeResult<()> {
        let lookup_key = if self.account_id_keyed.load(Ordering::SeqCst) {
            &account.account_id_hex
        } else {
            &account.label
        };
        self.remove_calls.lock().unwrap().push(lookup_key.clone());
        if self.fail_remove.load(Ordering::SeqCst)
            || self.fail_remove_keys.lock().unwrap().contains(lookup_key)
        {
            return Err(AccountHomeError::SecretStore(
                "injected removal failure".into(),
            ));
        }
        self.keys.lock().unwrap().remove(lookup_key);
        if self.fail_remove_after_delete.load(Ordering::SeqCst) {
            return Err(AccountHomeError::SecretStore(
                "injected post-delete failure".into(),
            ));
        }
        Ok(())
    }
}

#[test]
fn onboarding_latest_evidence_and_recovery_journal_are_private() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let account = home.create_nostr_account().unwrap();
    home.set_account_signed_out(&account.label, true).unwrap();
    let first = br#"{"approved":true,"signed":"uncertain"}"#;
    home.set_account_onboarding(&account.label, first).unwrap();
    home.archive_account_onboarding(&account.label).unwrap();
    assert_eq!(
        home.cancelled_account_onboarding(&account.label)
            .unwrap()
            .unwrap(),
        first
    );
    let latest = b"latest cancellation";
    home.set_account_onboarding(&account.label, latest).unwrap();
    home.archive_account_onboarding(&account.label).unwrap();
    home.archive_account_onboarding(&account.label).unwrap();
    assert_eq!(
        home.cancelled_account_onboarding(&account.label)
            .unwrap()
            .unwrap(),
        latest
    );
    let opaque = b"opaque recovery journal";
    assert!(
        home.finish_recovered_account_onboarding(&account.label, b"tombstone")
            .is_err()
    );
    home.set_account_onboarding_recovery(&account.label, opaque)
        .unwrap();
    home.finish_recovered_account_onboarding(&account.label, b"tombstone")
        .unwrap();
    assert_eq!(
        home.account_onboarding_recovery(&account.label)
            .unwrap()
            .unwrap(),
        opaque
    );
    assert_eq!(
        home.cancelled_account_onboarding(&account.label)
            .unwrap()
            .unwrap(),
        b"tombstone"
    );
    #[cfg(unix)]
    {
        let directory = home.account_dir(&account.label);
        assert_eq!(
            std::fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
            0o700
        );
        for name in ["onboarding-cancelled.json", "onboarding-recovery.json"] {
            assert_eq!(
                std::fs::metadata(directory.join(name))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }
}

#[test]
fn replaceable_record_floors_only_advance_and_survive_reopen() {
    let root = tempfile::tempdir().unwrap();
    let home = AccountHome::open(root.path());
    let account = home.create_nostr_account().unwrap();
    assert!(
        home.replaceable_record_floors(&account.label)
            .unwrap()
            .is_empty()
    );

    home.advance_replaceable_record_floor(&account.label, 3, 20)
        .unwrap();
    home.advance_replaceable_record_floor(&account.label, 3, 10)
        .unwrap();
    home.advance_replaceable_record_floor(&account.label, 0, 5)
        .unwrap();

    let reopened = AccountHome::open(root.path());
    let floors = reopened
        .replaceable_record_floors(&account.account_id_hex)
        .unwrap();
    assert_eq!(floors.get(&3), Some(&20), "a floor never moves backwards");
    assert_eq!(floors.get(&0), Some(&5));
    #[cfg(unix)]
    {
        let mode = std::fs::metadata(
            reopened
                .account_dir(&account.label)
                .join("replaceable-floors.json"),
        )
        .unwrap()
        .permissions()
        .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

/// Owed relay-list replication survives a reopen as owner-only bytes and
/// is removed by `None` (mdk#4202).
#[test]
fn relay_list_replication_persists_privately_until_removed() {
    let root = tempfile::tempdir().unwrap();
    let home = AccountHome::open(root.path());
    let account = home.create_nostr_account().unwrap();
    assert_eq!(home.relay_list_replication(&account.label).unwrap(), None);

    home.set_relay_list_replication(&account.label, Some(b"owed"))
        .unwrap();
    let reopened = AccountHome::open(root.path());
    assert_eq!(
        reopened
            .relay_list_replication(&account.account_id_hex)
            .unwrap()
            .as_deref(),
        Some(&b"owed"[..])
    );
    #[cfg(unix)]
    assert_eq!(
        file_mode(
            &reopened
                .account_dir(&account.label)
                .join("relay-list-replication.json")
        ),
        0o600
    );

    reopened
        .set_relay_list_replication(&account.label, None)
        .unwrap();
    reopened
        .set_relay_list_replication(&account.label, None)
        .unwrap();
    assert_eq!(
        reopened.relay_list_replication(&account.label).unwrap(),
        None
    );
}

#[cfg(unix)]
#[test]
fn wipe_tombstones_directory_is_created_owner_only() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let account = home.create_account("tombstone-mode").unwrap();
    home.remove_account(&account.label).unwrap();
    let tombstone_root = dir.path().join(".wipe-tombstones");
    assert_eq!(file_mode(&tombstone_root), 0o700);
}

#[test]
fn account_home_rejects_windows_reserved_names_and_unsafe_labels() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let secret_hex = nostr::prelude::Keys::generate()
        .secret_key()
        .to_secret_hex();

    for label in [
        "CON",
        "con",
        "CON.json",
        "CON .txt",
        "CONIN$",
        "CONOUT$",
        "PRN",
        "AUX",
        "NUL",
        "COM1",
        "com9.txt",
        "COM\u{00B9}",
        "LPT1",
        "lpt9",
        "LPT\u{00B3}",
        "alice.",
        "alice ",
        " alice",
        "a<b",
        "a>b",
        "a\"b",
        "a|b",
        "a?b",
        "a*b",
    ] {
        assert!(
            matches!(
                home.import_account(label, &secret_hex),
                Err(AccountHomeError::InvalidAccountLabel(rejected)) if rejected == label
            ),
            "label {label:?} must be rejected on import"
        );
        assert!(
            matches!(
                home.create_account(label),
                Err(AccountHomeError::InvalidAccountLabel(rejected)) if rejected == label
            ),
            "label {label:?} must be rejected on create"
        );
    }

    for traversal in ["", ".", "..", "../escape", "a/b", "a\\b", "a:b", "a\0b"] {
        assert!(
            matches!(
                home.try_account_dir(traversal),
                Err(AccountHomeError::InvalidAccountLabel(rejected)) if rejected == traversal
            ),
            "try_account_dir must reject {traversal:?}"
        );
    }

    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = home.account_dir("../escape");
        }))
        .is_err()
    );

    // A tampered on-disk account.json with a traversal label must be rejected
    // when read rather than flowing into account_dir.
    let valid = home.create_account("tampered").unwrap();
    let record_path = home.account_dir(&valid.label).join("account.json");
    let mut bad = valid.clone();
    bad.label = "../escape".to_owned();
    fs_private::write_private(&record_path, &serde_json::to_vec(&bad).unwrap()).unwrap();
    assert!(matches!(
        home.account("tampered"),
        Err(AccountHomeError::InvalidAccountLabel(label)) if label == "../escape"
    ));
    assert!(matches!(
        home.accounts_strict(),
        Err(AccountHomeError::InvalidAccountLabel(label)) if label == "../escape"
    ));
}

#[cfg(unix)]
#[test]
fn legacy_unix_account_labels_remain_readable_and_removable_on_upgrade() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());

    // Simulate accounts created on Unix before stricter portable label rules
    // rejected trailing dots, Windows device names, or `?` on create/import.
    let mut legacy_accounts = Vec::new();
    for label in ["bot.", "CON", "a?b"] {
        let keys = nostr::prelude::Keys::generate();
        let summary = AccountSummary {
            label: label.to_owned(),
            account_id_hex: keys.public_key().to_hex(),
            local_signing: true,
            external_signing: false,
            signed_out: false,
            unlinked: false,
        };
        let account_dir = dir.path().join("accounts").join(label);
        fs_private::create_dir_all_private(&account_dir).unwrap();
        fs_private::write_private(
            &account_dir.join("account.json"),
            &serde_json::to_vec_pretty(&summary).unwrap(),
        )
        .unwrap();
        fs_private::write_private(
            &account_dir.join("secret.json"),
            &serde_json::to_vec_pretty(&serde_json::json!({
                "version": 1,
                "backend": "local-dev-file",
                "secret_key_hex": keys.secret_key().to_secret_hex(),
            }))
            .unwrap(),
        )
        .unwrap();
        legacy_accounts.push((summary, keys));
    }

    assert_eq!(home.accounts().unwrap().len(), 3);
    assert_eq!(home.accounts_strict().unwrap().len(), 3);

    for (summary, keys) in &legacy_accounts {
        assert_eq!(home.account(&summary.label).unwrap(), *summary);
        assert_eq!(
            home.try_account_dir(&summary.label).unwrap(),
            dir.path().join("accounts").join(&summary.label)
        );
        assert_eq!(
            home.account_dir(&summary.label),
            dir.path().join("accounts").join(&summary.label)
        );
        assert_eq!(
            home.load_signing_keys(&summary.label).unwrap().public_key(),
            keys.public_key()
        );
        let secret_hex = keys.secret_key().to_secret_hex();
        // Idempotent import must reuse an existing legacy label.
        assert_eq!(
            home.import_account_idempotent(&summary.label, &secret_hex)
                .unwrap(),
            *summary
        );
        // Updating existing legacy records (sign-out, sign-in, signed-out
        // idempotent import, and marking unlinked) must continue to work.
        let signed_out = home.set_account_signed_out(&summary.label, true).unwrap();
        assert!(signed_out.signed_out);
        let signed_in = home.set_account_signed_out(&summary.label, false).unwrap();
        assert!(!signed_in.signed_out);
        home.set_account_signed_out(&summary.label, true).unwrap();
        let reactivated = home
            .import_account_idempotent(&summary.label, &secret_hex)
            .unwrap();
        assert!(!reactivated.signed_out);
        // Removing the local secret and re-running idempotent import must also
        // repair the existing legacy label rather than rejecting it.
        std::fs::remove_file(home.account_dir(&summary.label).join("secret.json")).unwrap();
        assert_eq!(
            home.import_account_idempotent(&summary.label, &secret_hex)
                .unwrap(),
            *summary
        );
        assert_eq!(
            home.load_signing_keys(&summary.label).unwrap().public_key(),
            keys.public_key()
        );
        let unlinked = home.mark_account_unlinked(&summary.label).unwrap();
        assert!(unlinked.unlinked);
        home.remove_account(&summary.label).unwrap();
    }
    assert!(home.accounts_strict().unwrap().is_empty());

    // Once removed, creating a brand-new account under a legacy non-portable
    // label via idempotent import is rejected.
    let fresh_secret = nostr::prelude::Keys::generate()
        .secret_key()
        .to_secret_hex();
    assert!(matches!(
        home.import_account_idempotent("bot.", &fresh_secret),
        Err(AccountHomeError::InvalidAccountLabel(label)) if label == "bot."
    ));
}

#[test]
fn remove_account_resolves_shared_credential_lookup_before_tombstone_commit() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemorySecretStore::default());
    store.account_id_keyed.store(true, Ordering::SeqCst);
    let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
    let account = home.create_account("lookup-fails").unwrap();

    store.fail_account_id_lookup.store(true, Ordering::SeqCst);
    assert!(matches!(
        home.remove_account(&account.label),
        Err(AccountHomeError::SecretStore(_))
    ));
    assert_eq!(
        home.account(&account.label).unwrap(),
        account,
        "a pre-commit lookup failure must leave the account live"
    );
    assert!(
        !dir.path().join(".wipe-tombstones").exists(),
        "no tombstone may be created when pre-commit policy lookup fails"
    );
    assert_eq!(store.keys.lock().unwrap().len(), 1);
}

#[test]
fn remove_account_post_commit_secret_removal_failure_still_scrubs_and_deletes_tombstone() {
    #[cfg(unix)]
    use std::io::Read;

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemorySecretStore::default());
    store.account_id_keyed.store(true, Ordering::SeqCst);
    let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
    let account = home.create_account("post-commit-fail").unwrap();

    // Plant both local secret files inside the account directory so we can
    // prove neither scrub is skipped when secret_store.remove_secret fails.
    let account_dir = home.account_dir(&account.label);
    let local_secret = account_dir.join("secret.json");
    let external_secret = account_dir.join(marmot_account::EXTERNAL_SQLCIPHER_SECRET_FILE);
    fs_private::write_private(&local_secret, b"local-signing-secret-bytes").unwrap();
    fs_private::write_private(&external_secret, b"external-sqlcipher-secret-bytes").unwrap();

    #[cfg(unix)]
    let (mut local_handle, mut external_handle) = (
        std::fs::File::open(&local_secret).unwrap(),
        std::fs::File::open(&external_secret).unwrap(),
    );

    store.fail_remove.store(true, Ordering::SeqCst);
    assert!(
        matches!(
            home.remove_account(&account.label),
            Err(AccountHomeError::SecretStore(_))
        ),
        "post-commit secret-store deletion failure must still be surfaced after local cleanup completes"
    );

    assert!(matches!(
        home.account(&account.label),
        Err(AccountHomeError::UnknownAccount(_))
    ));
    assert!(!account_dir.exists());
    let remaining_tombstones: Vec<_> = std::fs::read_dir(dir.path().join(".wipe-tombstones"))
        .unwrap()
        .collect();
    assert!(
        remaining_tombstones.is_empty(),
        "tombstone directory must be removed after scrubbing"
    );

    #[cfg(unix)]
    {
        let mut local_bytes = Vec::new();
        local_handle.read_to_end(&mut local_bytes).unwrap();
        assert!(!local_bytes.is_empty());
        assert!(
            local_bytes.iter().all(|b| *b == 0),
            "tombstoned secret.json must be scrubbed"
        );
        let mut external_bytes = Vec::new();
        external_handle.read_to_end(&mut external_bytes).unwrap();
        assert!(!external_bytes.is_empty());
        assert!(
            external_bytes.iter().all(|b| *b == 0),
            "tombstoned .external-sqlcipher-secret must be scrubbed"
        );
    }

    // Also verify an external-signer account whose external DB credential
    // removal fails post-commit still scrubs local secret files and deletes
    // its tombstone before returning the secret-store error.
    let ext_keys = nostr::prelude::Keys::generate();
    let external = home
        .add_external_signer_account(&ext_keys.public_key().to_hex())
        .unwrap();
    home.external_database_secret(&external.label, ExternalSecretMode::Create)
        .unwrap();
    let ext_dir = home.account_dir(&external.label);
    let ext_local_secret = ext_dir.join(marmot_account::EXTERNAL_SQLCIPHER_SECRET_FILE);
    fs_private::write_private(&ext_local_secret, b"legacy-external-sqlcipher-key").unwrap();
    #[cfg(unix)]
    let mut ext_local_handle = std::fs::File::open(&ext_local_secret).unwrap();

    assert!(
        matches!(
            home.remove_account(&external.label),
            Err(AccountHomeError::SecretStore(_))
        ),
        "post-commit external DB secret deletion failure must still be surfaced after local cleanup completes"
    );
    assert!(matches!(
        home.account(&external.label),
        Err(AccountHomeError::UnknownAccount(_))
    ));
    assert!(!ext_dir.exists());
    let remaining_tombstones: Vec<_> = std::fs::read_dir(dir.path().join(".wipe-tombstones"))
        .unwrap()
        .collect();
    assert!(remaining_tombstones.is_empty());
    #[cfg(unix)]
    {
        let mut ext_bytes = Vec::new();
        ext_local_handle.read_to_end(&mut ext_bytes).unwrap();
        assert!(!ext_bytes.is_empty());
        assert!(ext_bytes.iter().all(|b| *b == 0));
    }
}

#[test]
fn remove_public_account_scrubs_orphaned_same_id_credential_unless_signing_twin_exists() {
    // Reinstall scenario: a signing credential for `keys` survived in an
    // account-id-keyed vault, and the fresh home only adds a public record for
    // the same account ID. Explicit removal must still delete the orphaned
    // credential when no signing twin exists.
    let store = Arc::new(MemorySecretStore::default());
    store.account_id_keyed.store(true, Ordering::SeqCst);

    let first_dir = tempfile::tempdir().unwrap();
    let first_home = AccountHome::open_with_secret_store(first_dir.path(), store.clone());
    let created = first_home.create_account("before-reinstall").unwrap();
    assert!(
        store
            .has_secret_for_account_id(&created.account_id_hex)
            .unwrap()
    );
    // Simulate uninstall: the previous home directory is gone while the
    // account-id-keyed vault entry survives.
    drop(first_home);
    drop(first_dir);

    let reinstall_dir = tempfile::tempdir().unwrap();
    let reinstall_home = AccountHome::open_with_secret_store(reinstall_dir.path(), store.clone());
    let public_record = reinstall_home
        .add_public_account(&created.account_id_hex)
        .unwrap();
    assert!(!public_record.local_signing);

    reinstall_home.remove_account(&public_record.label).unwrap();
    assert!(
        !store
            .has_secret_for_account_id(&created.account_id_hex)
            .unwrap(),
        "removing a public record with no signing twin must delete a surviving same-ID credential"
    );

    // Twin-preservation check: if a signing twin DOES still exist in the same
    // home, removing the public record must preserve the shared credential.
    let twin_dir = tempfile::tempdir().unwrap();
    let twin_home = AccountHome::open_with_secret_store(twin_dir.path(), store.clone());
    let signing_twin = twin_home.create_account("signing-twin").unwrap();
    let public_twin = twin_home
        .add_public_account(&signing_twin.account_id_hex)
        .unwrap();

    twin_home.remove_account(&public_twin.label).unwrap();
    assert!(
        store
            .has_secret_for_account_id(&signing_twin.account_id_hex)
            .unwrap(),
        "removing a public record must preserve the credential when a signing twin still exists"
    );
    assert_eq!(
        twin_home
            .load_signing_keys(&signing_twin.label)
            .unwrap()
            .public_key()
            .to_hex(),
        signing_twin.account_id_hex
    );
}

#[test]
fn reconcile_pending_credential_cleanup_recovers_after_post_commit_signing_secret_failure() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemorySecretStore::default());
    store.account_id_keyed.store(true, Ordering::SeqCst);
    let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
    let keys = nostr::prelude::Keys::generate();
    let secret_hex = keys.secret_key().to_secret_hex();
    let nsec = nostr::nips::nip19::ToBech32::to_bech32(keys.secret_key()).unwrap();
    let account = home.import_nostr_account(&nsec).unwrap();

    store.fail_remove.store(true, Ordering::SeqCst);
    assert!(matches!(
        home.remove_account(&account.label),
        Err(AccountHomeError::SecretStore(_))
    ));

    let tombstones: Vec<_> = std::fs::read_dir(dir.path().join(".wipe-tombstones"))
        .unwrap()
        .collect();
    assert!(tombstones.is_empty());

    let cleanups_dir = dir.path().join(".pending-credential-cleanups");
    #[cfg(unix)]
    assert_eq!(file_mode(&cleanups_dir), 0o700);
    let journal_entries: Vec<_> = std::fs::read_dir(&cleanups_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(journal_entries.len(), 1);
    let journal_path = &journal_entries[0];
    #[cfg(unix)]
    assert_eq!(file_mode(journal_path), 0o600);
    let raw_journal = std::fs::read_to_string(journal_path).unwrap();
    assert!(!raw_journal.contains(&secret_hex));
    assert!(!raw_journal.contains(&nsec));
    let journal_json: serde_json::Value = serde_json::from_str(&raw_journal).unwrap();
    assert_eq!(journal_json["version"], 1);
    assert_eq!(journal_json["label"], account.label);
    assert_eq!(journal_json["account_id_hex"], account.account_id_hex);
    assert!(journal_json["tombstone_name"].is_string());
    assert_eq!(journal_json["remove_signing_secret"], true);
    assert_eq!(journal_json["remove_external_database_secret"], false);

    store.remove_calls.lock().unwrap().clear();
    let reopened = AccountHome::open_with_secret_store(dir.path(), store.clone());
    assert!(reopened.accounts().unwrap().is_empty());
    assert!(reopened.accounts_strict().unwrap().is_empty());
    assert!(matches!(
        reopened.account(&account.label),
        Err(AccountHomeError::UnknownAccount(_))
    ));
    assert!(
        store.remove_calls.lock().unwrap().is_empty(),
        "open and read-only lookups must not reconcile or touch the secret store"
    );

    assert_eq!(
        reopened.reconcile_pending_credential_cleanups().unwrap(),
        PendingCredentialCleanupReport {
            reconciled: 0,
            pending: 1,
        }
    );
    assert_eq!(
        std::fs::read_to_string(journal_path).unwrap(),
        raw_journal,
        "journal must remain immutable across failed retry without rewrite"
    );
    assert!(
        std::fs::read_dir(&cleanups_dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .all(|entry| !entry.file_name().to_string_lossy().contains(".old.")),
        "no .old. replacement artifact may exist in pending cleanups directory"
    );
    assert!(
        store
            .has_secret_for_account_id(&account.account_id_hex)
            .unwrap()
    );

    store.fail_remove.store(false, Ordering::SeqCst);
    store.remove_calls.lock().unwrap().clear();
    assert_eq!(
        reopened.reconcile_pending_credential_cleanups().unwrap(),
        PendingCredentialCleanupReport {
            reconciled: 1,
            pending: 0,
        }
    );
    assert!(
        !store
            .has_secret_for_account_id(&account.account_id_hex)
            .unwrap()
    );
    assert_eq!(
        store.remove_calls.lock().unwrap().as_slice(),
        std::slice::from_ref(&account.account_id_hex)
    );
    assert_eq!(std::fs::read_dir(&cleanups_dir).unwrap().count(), 0);
    assert_eq!(
        reopened.reconcile_pending_credential_cleanups().unwrap(),
        PendingCredentialCleanupReport::default()
    );

    // Part B: bare AccountHome callers recover automatically on mutation without
    // calling reconcile_pending_credential_cleanups() explicitly.
    let dir2 = tempfile::tempdir().unwrap();
    let store2 = Arc::new(MemorySecretStore::default());
    store2.account_id_keyed.store(true, Ordering::SeqCst);
    let home2 = AccountHome::open_with_secret_store(dir2.path(), store2.clone());
    let imported2 = home2.import_nostr_account(&nsec).unwrap();
    store2.fail_remove.store(true, Ordering::SeqCst);
    assert!(matches!(
        home2.remove_account(&imported2.label),
        Err(AccountHomeError::SecretStore(_))
    ));
    store2.fail_remove.store(false, Ordering::SeqCst);

    let reopened2 = AccountHome::open_with_secret_store(dir2.path(), store2);
    let reimported = reopened2.import_nostr_account(&nsec).unwrap();
    assert_eq!(reimported.account_id_hex, imported2.account_id_hex);
    assert_eq!(
        reopened2
            .load_signing_keys(&reimported.label)
            .unwrap()
            .public_key(),
        keys.public_key()
    );
}

#[test]
fn reconcile_pending_credential_cleanup_handles_external_signer_partial_failure() {
    // Case A: external DB secret deletion fails while same-ID signing secret succeeds.
    {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(MemorySecretStore::default());
        store.account_id_keyed.store(true, Ordering::SeqCst);
        let ext_keys = nostr::prelude::Keys::generate();
        let ext_pubkey = ext_keys.public_key().to_hex();
        let ext_nsec = nostr::nips::nip19::ToBech32::to_bech32(ext_keys.secret_key()).unwrap();
        // Seed a surviving same-ID signing credential from a previous install.
        {
            let first_dir = tempfile::tempdir().unwrap();
            let first_home = AccountHome::open_with_secret_store(first_dir.path(), store.clone());
            first_home.import_nostr_account(&ext_nsec).unwrap();
        }

        let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
        let ext = home.add_external_signer_account(&ext_pubkey).unwrap();
        home.external_database_secret(&ext.label, ExternalSecretMode::Create)
            .unwrap();
        let ext_db_key = store
            .keys
            .lock()
            .unwrap()
            .keys()
            .find(|key| *key != &ext.account_id_hex)
            .unwrap()
            .clone();

        store
            .fail_remove_keys
            .lock()
            .unwrap()
            .insert(ext_db_key.clone());
        assert!(matches!(
            home.remove_account(&ext.label),
            Err(AccountHomeError::SecretStore(_))
        ));
        assert!(
            !store
                .has_secret_for_account_id(&ext.account_id_hex)
                .unwrap(),
            "signing credential removal succeeded immediately and must not stay pending"
        );
        assert!(store.has_secret_for_account_id(&ext_db_key).unwrap());

        let cleanups_dir = dir.path().join(".pending-credential-cleanups");
        let journal_path = std::fs::read_dir(&cleanups_dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let raw_journal = std::fs::read_to_string(&journal_path).unwrap();
        let journal: serde_json::Value = serde_json::from_str(&raw_journal).unwrap();
        assert_eq!(journal["remove_external_database_secret"], true);
        assert_eq!(journal["remove_signing_secret"], true);
        assert!(journal["tombstone_name"].is_string());

        store.fail_remove_keys.lock().unwrap().clear();
        store.remove_calls.lock().unwrap().clear();
        let reopened = AccountHome::open_with_secret_store(dir.path(), store.clone());
        assert_eq!(
            reopened.reconcile_pending_credential_cleanups().unwrap(),
            PendingCredentialCleanupReport {
                reconciled: 1,
                pending: 0,
            }
        );
        assert!(store.remove_calls.lock().unwrap().contains(&ext_db_key));
        assert!(store.keys.lock().unwrap().is_empty());
        assert_eq!(std::fs::read_dir(&cleanups_dir).unwrap().count(), 0);
    }

    // Case B: signing secret deletion fails while external DB secret succeeds.
    {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(MemorySecretStore::default());
        store.account_id_keyed.store(true, Ordering::SeqCst);
        let ext_keys = nostr::prelude::Keys::generate();
        let ext_pubkey = ext_keys.public_key().to_hex();
        let ext_nsec = nostr::nips::nip19::ToBech32::to_bech32(ext_keys.secret_key()).unwrap();
        {
            let first_dir = tempfile::tempdir().unwrap();
            let first_home = AccountHome::open_with_secret_store(first_dir.path(), store.clone());
            first_home.import_nostr_account(&ext_nsec).unwrap();
        }

        let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
        let ext = home.add_external_signer_account(&ext_pubkey).unwrap();
        home.external_database_secret(&ext.label, ExternalSecretMode::Create)
            .unwrap();
        let ext_db_key = store
            .keys
            .lock()
            .unwrap()
            .keys()
            .find(|key| *key != &ext.account_id_hex)
            .unwrap()
            .clone();

        store
            .fail_remove_keys
            .lock()
            .unwrap()
            .insert(ext.account_id_hex.clone());
        assert!(matches!(
            home.remove_account(&ext.label),
            Err(AccountHomeError::SecretStore(_))
        ));
        assert!(!store.has_secret_for_account_id(&ext_db_key).unwrap());
        assert!(
            store
                .has_secret_for_account_id(&ext.account_id_hex)
                .unwrap()
        );

        let cleanups_dir = dir.path().join(".pending-credential-cleanups");
        let journal_path = std::fs::read_dir(&cleanups_dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let raw_journal = std::fs::read_to_string(&journal_path).unwrap();
        let journal: serde_json::Value = serde_json::from_str(&raw_journal).unwrap();
        assert_eq!(journal["remove_external_database_secret"], true);
        assert_eq!(journal["remove_signing_secret"], true);
        assert!(journal["tombstone_name"].is_string());

        store.fail_remove_keys.lock().unwrap().clear();
        store.remove_calls.lock().unwrap().clear();
        let reopened = AccountHome::open_with_secret_store(dir.path(), store.clone());
        assert_eq!(
            reopened.reconcile_pending_credential_cleanups().unwrap(),
            PendingCredentialCleanupReport {
                reconciled: 1,
                pending: 0,
            }
        );
        assert!(
            store
                .remove_calls
                .lock()
                .unwrap()
                .contains(&ext.account_id_hex)
        );
        assert!(store.keys.lock().unwrap().is_empty());
        assert_eq!(std::fs::read_dir(&cleanups_dir).unwrap().count(), 0);
    }

    // Case C: re-adding the external signer auto-reconciles the stale DB secret
    // so a fresh DB secret is minted rather than reusing the old wiped one.
    {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(MemorySecretStore::default());
        store.account_id_keyed.store(true, Ordering::SeqCst);
        let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
        let ext_pubkey = nostr::prelude::Keys::generate().public_key().to_hex();
        let ext = home.add_external_signer_account(&ext_pubkey).unwrap();
        let old_db_key = home
            .external_database_secret(&ext.label, ExternalSecretMode::Create)
            .unwrap();

        store.fail_remove.store(true, Ordering::SeqCst);
        assert!(matches!(
            home.remove_account(&ext.label),
            Err(AccountHomeError::SecretStore(_))
        ));
        store.fail_remove.store(false, Ordering::SeqCst);

        let reopened = AccountHome::open_with_secret_store(dir.path(), store);
        let readded = reopened.add_external_signer_account(&ext_pubkey).unwrap();
        let new_db_key = reopened
            .external_database_secret(&readded.label, ExternalSecretMode::Create)
            .unwrap();
        assert_ne!(new_db_key.as_slice(), old_db_key.as_slice());
    }
}

#[test]
fn reconcile_pending_credential_cleanup_recovers_mid_wipe_crash_without_touching_unrelated_tombstones()
 {
    #[cfg(unix)]
    use std::io::Read;

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemorySecretStore::default());
    store.account_id_keyed.store(true, Ordering::SeqCst);
    let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
    let wiped = home.create_account("wiped").unwrap();

    let tombstone_root = dir.path().join(".wipe-tombstones");
    fs_private::create_dir_all_private(&tombstone_root).unwrap();
    let named_tombstone = tombstone_root.join("wiped.999.0");
    std::fs::rename(home.account_dir(&wiped.label), &named_tombstone).unwrap();
    let local_secret = named_tombstone.join("secret.json");
    let external_secret = named_tombstone.join(marmot_account::EXTERNAL_SQLCIPHER_SECRET_FILE);
    fs_private::write_private(&local_secret, b"mid-wipe-local-secret").unwrap();
    fs_private::write_private(&external_secret, b"mid-wipe-external-secret").unwrap();
    #[cfg(unix)]
    let (mut local_fd, mut external_fd) = (
        std::fs::File::open(&local_secret).unwrap(),
        std::fs::File::open(&external_secret).unwrap(),
    );

    let unrelated_dir = tombstone_root.join("other");
    std::fs::create_dir_all(&unrelated_dir).unwrap();
    let unrelated_file = unrelated_dir.join("keep.txt");
    std::fs::write(&unrelated_file, b"KEEP_ME").unwrap();

    let cleanups_dir = dir.path().join(".pending-credential-cleanups");
    fs_private::create_dir_all_private(&cleanups_dir).unwrap();
    let journal_path = cleanups_dir.join("wiped.999.0.json");
    fs_private::write_private(
        &journal_path,
        &serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "label": wiped.label,
            "account_id_hex": wiped.account_id_hex,
            "tombstone_name": "wiped.999.0",
            "remove_signing_secret": true,
            "remove_external_database_secret": false,
        }))
        .unwrap(),
    )
    .unwrap();

    let reopened = AccountHome::open_with_secret_store(dir.path(), store.clone());
    assert_eq!(
        reopened.reconcile_pending_credential_cleanups().unwrap(),
        PendingCredentialCleanupReport {
            reconciled: 1,
            pending: 0,
        }
    );
    assert!(!named_tombstone.exists());
    assert_eq!(std::fs::read(&unrelated_file).unwrap(), b"KEEP_ME");
    assert!(!journal_path.exists());
    assert!(
        !store
            .has_secret_for_account_id(&wiped.account_id_hex)
            .unwrap()
    );
    #[cfg(unix)]
    {
        let mut local_bytes = Vec::new();
        local_fd.read_to_end(&mut local_bytes).unwrap();
        assert!(!local_bytes.is_empty());
        assert!(local_bytes.iter().all(|b| *b == 0));

        let mut external_bytes = Vec::new();
        external_fd.read_to_end(&mut external_bytes).unwrap();
        assert!(!external_bytes.is_empty());
        assert!(external_bytes.iter().all(|b| *b == 0));
    }

    // Traversal and symlink safety: crafted or symlinked tombstones must never
    // reach outside `.wipe-tombstones/`.
    let outside_dir = dir.path().join("outside-target");
    std::fs::create_dir_all(&outside_dir).unwrap();
    let outside_keep = outside_dir.join("keep.txt");
    std::fs::write(&outside_keep, b"OUTSIDE_UNTOUCHED").unwrap();
    fs_private::write_private(
        &cleanups_dir.join("escape.json"),
        &serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "label": "escaped",
            "account_id_hex": wiped.account_id_hex,
            "tombstone_name": "../outside-target",
            "remove_signing_secret": false,
            "remove_external_database_secret": false,
        }))
        .unwrap(),
    )
    .unwrap();

    #[cfg(unix)]
    let (symlink_target_dir, symlink_keep) = {
        let symlink_target = tempfile::tempdir().unwrap();
        let keep = symlink_target.path().join("keep.txt");
        std::fs::write(&keep, b"SYMLINK_UNTOUCHED").unwrap();
        std::os::unix::fs::symlink(symlink_target.path(), tombstone_root.join("symlinked"))
            .unwrap();
        fs_private::write_private(
            &cleanups_dir.join("symlinked.json"),
            &serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "label": "symlinked",
                "account_id_hex": wiped.account_id_hex,
                "tombstone_name": "symlinked",
                "remove_signing_secret": false,
                "remove_external_database_secret": false,
            }))
            .unwrap(),
        )
        .unwrap();
        (symlink_target, keep)
    };

    let report = reopened.reconcile_pending_credential_cleanups().unwrap();
    assert_eq!(report.reconciled, 0);
    #[cfg(unix)]
    {
        assert_eq!(report.pending, 2);
        assert_eq!(std::fs::read(&symlink_keep).unwrap(), b"SYMLINK_UNTOUCHED");
        drop(symlink_target_dir);
    }
    #[cfg(not(unix))]
    assert_eq!(report.pending, 1);
    assert_eq!(std::fs::read(&outside_keep).unwrap(), b"OUTSIDE_UNTOUCHED");
}

#[test]
fn reconcile_pending_credential_cleanup_preserves_live_account_and_signing_twin_credentials() {
    // Part A: pre-commit crash journals must never delete credentials belonging
    // to still-live accounts.
    {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(MemorySecretStore::default());
        store.account_id_keyed.store(true, Ordering::SeqCst);
        let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
        let live_local = home.create_account("live-local").unwrap();
        let ext_pubkey = nostr::prelude::Keys::generate().public_key().to_hex();
        let live_ext = home.add_external_signer_account(&ext_pubkey).unwrap();
        let live_ext_db_secret = home
            .external_database_secret(&live_ext.label, ExternalSecretMode::Create)
            .unwrap();

        let cleanups_dir = dir.path().join(".pending-credential-cleanups");
        fs_private::create_dir_all_private(&cleanups_dir).unwrap();
        fs_private::write_private(
            &cleanups_dir.join("precommit-local.json"),
            &serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "label": live_local.label,
                "account_id_hex": live_local.account_id_hex,
                "tombstone_name": "live-local.999.0",
                "remove_signing_secret": true,
                "remove_external_database_secret": false,
            }))
            .unwrap(),
        )
        .unwrap();
        fs_private::write_private(
            &cleanups_dir.join("precommit-ext.json"),
            &serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "label": live_ext.label,
                "account_id_hex": live_ext.account_id_hex,
                "tombstone_name": null,
                "remove_signing_secret": false,
                "remove_external_database_secret": true,
            }))
            .unwrap(),
        )
        .unwrap();

        let reopened = AccountHome::open_with_secret_store(dir.path(), store.clone());
        assert_eq!(
            reopened.reconcile_pending_credential_cleanups().unwrap(),
            PendingCredentialCleanupReport {
                reconciled: 2,
                pending: 0,
            }
        );
        assert_eq!(std::fs::read_dir(&cleanups_dir).unwrap().count(), 0);
        assert_eq!(
            reopened
                .load_signing_keys(&live_local.label)
                .unwrap()
                .public_key()
                .to_hex(),
            live_local.account_id_hex
        );
        assert_eq!(
            reopened
                .external_database_secret(&live_ext.label, ExternalSecretMode::Existing)
                .unwrap()
                .as_slice(),
            live_ext_db_secret.as_slice()
        );
    }

    // Part B: live signing twin sharing `account_id_hex` must preserve the
    // shared credential in an account-id-keyed store.
    {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(MemorySecretStore::default());
        store.account_id_keyed.store(true, Ordering::SeqCst);
        let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
        let keys = nostr::prelude::Keys::generate();
        let account_id = keys.public_key().to_hex();
        let alice = home
            .import_account("alice", &keys.secret_key().to_secret_hex())
            .unwrap();

        store.fail_remove.store(true, Ordering::SeqCst);
        assert!(matches!(
            home.remove_account(&alice.label),
            Err(AccountHomeError::SecretStore(_))
        ));

        let bob = AccountSummary {
            label: "bob".to_owned(),
            account_id_hex: account_id.clone(),
            local_signing: true,
            external_signing: false,
            signed_out: false,
            unlinked: false,
        };
        let bob_dir = dir.path().join("accounts").join(&bob.label);
        std::fs::create_dir_all(&bob_dir).unwrap();
        fs_private::write_private(
            &bob_dir.join("account.json"),
            &serde_json::to_vec(&bob).unwrap(),
        )
        .unwrap();

        store.fail_remove.store(false, Ordering::SeqCst);
        store.remove_calls.lock().unwrap().clear();
        let reopened = AccountHome::open_with_secret_store(dir.path(), store.clone());
        assert_eq!(
            reopened.reconcile_pending_credential_cleanups().unwrap(),
            PendingCredentialCleanupReport {
                reconciled: 1,
                pending: 0,
            }
        );
        assert!(
            store.remove_calls.lock().unwrap().is_empty(),
            "shared credential must not be deleted while signing twin `bob` lives"
        );
        assert!(store.has_secret_for_account_id(&account_id).unwrap());
        assert_eq!(
            std::fs::read_dir(dir.path().join(".pending-credential-cleanups"))
                .unwrap()
                .count(),
            0
        );
        assert_eq!(
            reopened
                .load_signing_keys("bob")
                .unwrap()
                .public_key()
                .to_hex(),
            account_id
        );
    }

    // Part C: reusing the same label for a different identity while vault
    // removal still fails must preserve the pending obligation until the vault
    // recovers, then delete only the wiped identity's credential.
    {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(MemorySecretStore::default());
        store.account_id_keyed.store(true, Ordering::SeqCst);
        let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
        let keys_a = nostr::prelude::Keys::generate();
        let nsec_a = nostr::nips::nip19::ToBech32::to_bech32(keys_a.secret_key()).unwrap();
        let alice_a = home
            .import_account("alice", &keys_a.secret_key().to_secret_hex())
            .unwrap();

        store.fail_remove.store(true, Ordering::SeqCst);
        assert!(matches!(
            home.remove_account(&alice_a.label),
            Err(AccountHomeError::SecretStore(_))
        ));

        let keys_b = nostr::prelude::Keys::generate();
        let alice_b = home
            .import_account("alice", &keys_b.secret_key().to_secret_hex())
            .unwrap();
        assert_ne!(alice_a.account_id_hex, alice_b.account_id_hex);

        // Lookup failures while a different identity holds the label must keep
        // the cleanup pending rather than assuming the live label owns it.
        store.fail_account_id_lookup.store(true, Ordering::SeqCst);
        let reopened = AccountHome::open_with_secret_store(dir.path(), store.clone());
        assert_eq!(
            reopened.reconcile_pending_credential_cleanups().unwrap(),
            PendingCredentialCleanupReport {
                reconciled: 0,
                pending: 1,
            }
        );

        // Once reads work again but removal still fails, the obligation stays
        // queued in the journal.
        store.fail_account_id_lookup.store(false, Ordering::SeqCst);
        assert_eq!(
            reopened.reconcile_pending_credential_cleanups().unwrap(),
            PendingCredentialCleanupReport {
                reconciled: 0,
                pending: 1,
            }
        );
        assert!(
            store
                .has_secret_for_account_id(&alice_a.account_id_hex)
                .unwrap()
        );
        assert_eq!(
            std::fs::read_dir(dir.path().join(".pending-credential-cleanups"))
                .unwrap()
                .count(),
            1
        );

        // When the vault recovers, only wiped identity A is deleted; live
        // identity B keeps its credential and A can be re-imported cleanly.
        store.fail_remove.store(false, Ordering::SeqCst);
        store.remove_calls.lock().unwrap().clear();
        assert_eq!(
            reopened.reconcile_pending_credential_cleanups().unwrap(),
            PendingCredentialCleanupReport {
                reconciled: 1,
                pending: 0,
            }
        );
        assert_eq!(
            store.remove_calls.lock().unwrap().as_slice(),
            std::slice::from_ref(&alice_a.account_id_hex)
        );
        assert!(
            !store
                .has_secret_for_account_id(&alice_a.account_id_hex)
                .unwrap()
        );
        assert_eq!(
            reopened
                .load_signing_keys("alice")
                .unwrap()
                .public_key()
                .to_hex(),
            alice_b.account_id_hex
        );
        let reimported_a = reopened.import_nostr_account(&nsec_a).unwrap();
        assert_eq!(reimported_a.account_id_hex, alice_a.account_id_hex);
    }

    // Part D: label-only stores (`has_secret_for_account_id` == false) must
    // never delete a newly created same-label account's secret on reconcile.
    {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(MemorySecretStore::default());
        let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
        let keys_b = nostr::prelude::Keys::generate();
        let alice_b = home
            .import_account("alice", &keys_b.secret_key().to_secret_hex())
            .unwrap();
        let wiped_id_a = nostr::prelude::Keys::generate().public_key().to_hex();

        let cleanups_dir = dir.path().join(".pending-credential-cleanups");
        fs_private::create_dir_all_private(&cleanups_dir).unwrap();
        fs_private::write_private(
            &cleanups_dir.join("alice.999.0.json"),
            &serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "label": "alice",
                "account_id_hex": wiped_id_a,
                "tombstone_name": null,
                "remove_signing_secret": true,
                "remove_external_database_secret": false,
            }))
            .unwrap(),
        )
        .unwrap();

        store.remove_calls.lock().unwrap().clear();
        assert_eq!(
            home.reconcile_pending_credential_cleanups().unwrap(),
            PendingCredentialCleanupReport {
                reconciled: 1,
                pending: 0,
            }
        );
        assert!(store.remove_calls.lock().unwrap().is_empty());
        assert_eq!(
            home.load_signing_keys("alice")
                .unwrap()
                .public_key()
                .to_hex(),
            alice_b.account_id_hex
        );
    }

    // Part E: on a label-keyed store (`has_secret_for_account_id` == false),
    // importing the wiped identity under a different label creates a separate
    // credential entry for the new label, so reconciling the old label's
    // pending journal must delete the old label's independent credential
    // without touching the twin's entry.
    {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(MemorySecretStore::default());
        assert!(!store.account_id_keyed.load(Ordering::SeqCst));
        let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
        let keys = nostr::prelude::Keys::generate();
        let secret_hex = keys.secret_key().to_secret_hex();
        let alice = home.import_account("alice", &secret_hex).unwrap();

        store.fail_remove.store(true, Ordering::SeqCst);
        assert!(matches!(
            home.remove_account(&alice.label),
            Err(AccountHomeError::SecretStore(_))
        ));

        let bob = home.import_account("bob", &secret_hex).unwrap();
        assert_eq!(bob.account_id_hex, alice.account_id_hex);

        store.fail_remove.store(false, Ordering::SeqCst);
        store.remove_calls.lock().unwrap().clear();
        let reopened = AccountHome::open_with_secret_store(dir.path(), store.clone());
        assert_eq!(
            reopened.reconcile_pending_credential_cleanups().unwrap(),
            PendingCredentialCleanupReport {
                reconciled: 1,
                pending: 0,
            }
        );
        assert_eq!(
            store.remove_calls.lock().unwrap().as_slice(),
            &["alice".to_owned()]
        );
        assert!(!store.has_secret_for_label("alice").unwrap());
        assert!(store.has_secret_for_label("bob").unwrap());
        assert_eq!(
            reopened
                .load_signing_keys("bob")
                .unwrap()
                .public_key()
                .to_hex(),
            bob.account_id_hex
        );
        assert_eq!(
            std::fs::read_dir(dir.path().join(".pending-credential-cleanups"))
                .unwrap()
                .count(),
            0
        );
    }
}

#[test]
fn reconcile_pending_credential_cleanup_removes_orphaned_secrets_after_public_readd() {
    // Part A: Failed external-signing wipe followed by same-identity
    // `add_public_account` must still reconcile and delete the orphaned
    // external database secret once the vault recovers, without disturbing the
    // live public account.
    {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(MemorySecretStore::default());
        store.account_id_keyed.store(true, Ordering::SeqCst);
        let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
        let keys = nostr::prelude::Keys::generate();
        let pubkey_hex = keys.public_key().to_hex();
        let ext = home.add_external_signer_account(&pubkey_hex).unwrap();
        let _ext_db_secret = home
            .external_database_secret(&ext.label, ExternalSecretMode::Create)
            .unwrap();
        let ext_db_key = store
            .keys
            .lock()
            .unwrap()
            .keys()
            .find(|key| *key != &ext.account_id_hex)
            .unwrap()
            .clone();

        store.fail_remove.store(true, Ordering::SeqCst);
        assert!(matches!(
            home.remove_account(&ext.label),
            Err(AccountHomeError::SecretStore(_))
        ));

        let public_readd = home.add_public_account(&pubkey_hex).unwrap();
        assert_eq!(public_readd.label, ext.label);
        assert_eq!(public_readd.account_id_hex, ext.account_id_hex);
        assert!(!public_readd.external_signing);
        assert!(!public_readd.local_signing);

        store.fail_remove.store(false, Ordering::SeqCst);
        store.remove_calls.lock().unwrap().clear();
        let reopened = AccountHome::open_with_secret_store(dir.path(), store.clone());
        assert_eq!(
            reopened.reconcile_pending_credential_cleanups().unwrap(),
            PendingCredentialCleanupReport {
                reconciled: 1,
                pending: 0,
            }
        );
        assert!(
            store.remove_calls.lock().unwrap().contains(&ext_db_key),
            "orphaned external database credential must be removed when only a public account exists"
        );
        assert!(
            store.keys.lock().unwrap().is_empty(),
            "both external database and orphaned signing keys must be removed"
        );
        assert!(matches!(
            reopened.external_database_secret(&public_readd.label, ExternalSecretMode::Existing),
            Err(AccountHomeError::InvalidSecretKey)
        ));
        assert_eq!(reopened.account(&public_readd.label).unwrap(), public_readd);
        assert_eq!(
            std::fs::read_dir(dir.path().join(".pending-credential-cleanups"))
                .unwrap()
                .count(),
            0
        );
    }

    // Part B: Failed local-signing wipe followed by same-identity
    // `add_public_account` must still delete the orphaned signing secret once
    // the vault recovers on both account-id-keyed and label-keyed stores.
    for account_id_keyed in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(MemorySecretStore::default());
        store
            .account_id_keyed
            .store(account_id_keyed, Ordering::SeqCst);
        let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
        let keys = nostr::prelude::Keys::generate();
        let nsec = nostr::nips::nip19::ToBech32::to_bech32(keys.secret_key()).unwrap();
        let pubkey_hex = keys.public_key().to_hex();
        let local = home.import_nostr_account(&nsec).unwrap();

        store.fail_remove.store(true, Ordering::SeqCst);
        assert!(matches!(
            home.remove_account(&local.label),
            Err(AccountHomeError::SecretStore(_))
        ));

        let public_readd = home.add_public_account(&pubkey_hex).unwrap();
        assert_eq!(public_readd.label, local.label);
        assert_eq!(public_readd.account_id_hex, local.account_id_hex);
        assert!(!public_readd.local_signing);

        store.fail_remove.store(false, Ordering::SeqCst);
        store.remove_calls.lock().unwrap().clear();
        let reopened = AccountHome::open_with_secret_store(dir.path(), store.clone());
        assert_eq!(
            reopened.reconcile_pending_credential_cleanups().unwrap(),
            PendingCredentialCleanupReport {
                reconciled: 1,
                pending: 0,
            }
        );
        assert!(
            !store.remove_calls.lock().unwrap().is_empty(),
            "orphaned signing credential must be removed when only a public account exists"
        );
        assert!(
            !store.has_secret_for_account_id(&pubkey_hex).unwrap(),
            "account-id signing credential must be removed"
        );
        assert!(
            !store.has_secret_for_label(&public_readd.label).unwrap(),
            "label signing credential must be removed"
        );
        assert_eq!(reopened.account(&public_readd.label).unwrap(), public_readd);
        assert_eq!(
            std::fs::read_dir(dir.path().join(".pending-credential-cleanups"))
                .unwrap()
                .count(),
            0
        );
    }
}

#[test]
fn pq_identity_seed_is_independent_of_nsec_and_persists_across_reopen() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let home_a = AccountHome::open(dir_a.path());
    let home_b = AccountHome::open(dir_b.path());
    let nsec = "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99";

    let account_a = home_a.import_account("alice", nsec).unwrap();
    let account_b = home_b.import_account("alice", nsec).unwrap();
    assert!(home_a.pq_identity_seed(&account_a.label).unwrap().is_none());

    let seed_a = home_a.ensure_pq_identity_seed(&account_a.label).unwrap();
    let seed_b = home_b.ensure_pq_identity_seed(&account_b.label).unwrap();
    assert_ne!(
        seed_a.as_slice(),
        seed_b.as_slice(),
        "account ML-DSA-44 seed must come from independent CSPRNG, never derived from nsec"
    );
    assert_ne!(
        seed_a.as_slice(),
        home_a
            .load_signing_keys(&account_a.label)
            .unwrap()
            .secret_key()
            .as_secret_bytes()
    );

    let reopened_a = AccountHome::open(dir_a.path());
    assert_eq!(
        reopened_a
            .pq_identity_seed(&account_a.label)
            .unwrap()
            .unwrap()
            .as_slice(),
        seed_a.as_slice()
    );
    assert_eq!(
        reopened_a
            .ensure_pq_identity_seed(&account_a.label)
            .unwrap()
            .as_slice(),
        seed_a.as_slice()
    );

    // External-signer accounts can persist an account-level ML-DSA-44 seed;
    // public non-signing accounts cannot.
    let ext_keys = nostr::prelude::Keys::generate();
    let ext = home_a
        .add_external_signer_account(&ext_keys.public_key().to_hex())
        .unwrap();
    let ext_seed = home_a.ensure_pq_identity_seed(&ext.label).unwrap();
    assert_eq!(
        home_a
            .pq_identity_seed(&ext.label)
            .unwrap()
            .unwrap()
            .as_slice(),
        ext_seed.as_slice()
    );

    let tracked_keys = nostr::prelude::Keys::generate();
    let tracked = home_a
        .add_public_account(&tracked_keys.public_key().to_hex())
        .unwrap();
    assert!(matches!(
        home_a.ensure_pq_identity_seed(&tracked.label),
        Err(AccountHomeError::SecretNotFound(_))
    ));
}

#[test]
fn local_file_store_roundtrips_raw_seeds_outside_the_secp256k1_scalar_range() {
    // The account ML-DSA-44 seed is 32 uniform bytes, so the raw-secret codec
    // must accept values a Nostr secret key would reject.
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("local")
        .unwrap();
    let store = LocalFileSecretStore::new(dir.path());
    let probe = AccountSummary {
        label: "pq-probe".into(),
        ..account
    };
    for seed in [[0xff_u8; 32], [0x00_u8; 32]] {
        store.write_raw_secret(&probe, &seed).unwrap();
        assert_eq!(
            store.load_raw_secret(&probe).unwrap().as_slice(),
            seed.as_slice()
        );
    }
}

#[test]
fn pq_identity_seed_wipe_and_pending_cleanup_reconciliation() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemorySecretStore::default());
    store.account_id_keyed.store(true, Ordering::SeqCst);
    let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
    let account = home.create_account("alice").unwrap();
    let seed = home.ensure_pq_identity_seed(&account.label).unwrap();
    let pq_cred_id = {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(
            format!(
                ".pq-identity-mldsa44/{}-{}",
                account.account_id_hex, account.label
            )
            .as_bytes(),
        ))
    };
    assert!(store.keys.lock().unwrap().contains_key(&pq_cred_id));

    // Fail removal so the wipe journal records `remove_pq_identity_secret: true`
    // without leaking the seed.
    store
        .fail_remove_keys
        .lock()
        .unwrap()
        .insert(pq_cred_id.clone());
    assert!(matches!(
        home.remove_account(&account.label),
        Err(AccountHomeError::SecretStore(_))
    ));
    let cleanups_dir = dir.path().join(".pending-credential-cleanups");
    let journals: Vec<_> = std::fs::read_dir(&cleanups_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(journals.len(), 1);
    let raw_journal = std::fs::read_to_string(&journals[0]).unwrap();
    assert!(!raw_journal.contains(&hex::encode(*seed)));
    let journal_json: serde_json::Value = serde_json::from_str(&raw_journal).unwrap();
    assert_eq!(journal_json["remove_pq_identity_secret"], true);

    // Reopening and reconciling clears the PQ credential cleanly once the vault
    // recovers.
    store.fail_remove_keys.lock().unwrap().clear();
    let reopened = AccountHome::open_with_secret_store(dir.path(), store.clone());
    assert_eq!(
        reopened.reconcile_pending_credential_cleanups().unwrap(),
        PendingCredentialCleanupReport {
            reconciled: 1,
            pending: 0,
        }
    );
    assert!(!store.keys.lock().unwrap().contains_key(&pq_cred_id));
    assert_eq!(std::fs::read_dir(&cleanups_dir).unwrap().count(), 0);
}

#[test]
fn pq_identity_seed_is_kept_across_interruptions_and_replaced_only_when_gone() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemorySecretStore::default());
    let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
    let account = home.create_account("alice").unwrap();

    // Interrupted right after the vault write: the next open adopts that seed.
    store.interrupt_after_write.store(true, Ordering::SeqCst);
    let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        home.ensure_pq_identity_seed(&account.label)
    }));
    store.interrupt_after_write.store(false, Ordering::SeqCst);
    assert!(interrupted.is_err());
    let kept = home
        .pq_identity_seed(&account.label)
        .unwrap()
        .expect("an interrupted write keeps the seed");
    let seed = home.ensure_pq_identity_seed(&account.label).unwrap();
    assert_eq!(seed.as_slice(), kept.as_slice());

    // A vault that cannot answer fails the open instead of minting a key.
    store.fail_lookup.store(true, Ordering::SeqCst);
    assert!(matches!(
        home.ensure_pq_identity_seed(&account.label),
        Err(AccountHomeError::SecretStore(_))
    ));
    store.fail_lookup.store(false, Ordering::SeqCst);

    // A seed that is gone is replaced with a new key.
    let pq_cred_label = format!(
        ".pq-identity-mldsa44/{}-{}",
        account.account_id_hex, account.label
    );
    store.keys.lock().unwrap().remove(&pq_cred_label).unwrap();
    let replaced = home.ensure_pq_identity_seed(&account.label).unwrap();
    assert_ne!(replaced.as_slice(), seed.as_slice());
}

#[test]
fn a_replaced_pq_seed_is_the_one_every_later_open_uses() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemorySecretStore::default());
    let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
    let account = home.create_account("alice").unwrap();
    let own = home.ensure_pq_identity_seed(&account.label).unwrap();
    let adopted = [0x47_u8; 32];
    assert_ne!(own.as_slice(), adopted.as_slice());

    assert!(
        home.replace_pq_identity_seed(&account.label, &adopted)
            .unwrap()
    );
    assert!(
        !home
            .replace_pq_identity_seed(&account.label, &adopted)
            .unwrap(),
        "the seed already held changes nothing"
    );
    let reopened = AccountHome::open_with_secret_store(dir.path(), store.clone());
    assert_eq!(
        reopened
            .ensure_pq_identity_seed(&account.label)
            .unwrap()
            .as_slice(),
        adopted.as_slice()
    );

    // A write that fails leaves the adopted seed in place.
    store.fail_write.store(true, Ordering::SeqCst);
    assert!(matches!(
        home.replace_pq_identity_seed(&account.label, &[0x48; 32]),
        Err(AccountHomeError::SecretStore(_))
    ));
    store.fail_write.store(false, Ordering::SeqCst);
    assert_eq!(
        home.pq_identity_seed(&account.label)
            .unwrap()
            .unwrap()
            .as_slice(),
        adopted.as_slice()
    );
}

#[test]
fn removing_a_demoted_external_account_removes_its_pq_seed() {
    // Also when the vault cannot say whether it holds the seed.
    for locked in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(MemorySecretStore::default());
        let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
        let keys = nostr::prelude::Keys::generate();
        let account = home
            .add_external_signer_account(&keys.public_key().to_hex())
            .unwrap();
        home.ensure_pq_identity_seed(&account.label).unwrap();
        let pq_cred_label = format!(
            ".pq-identity-mldsa44/{}-{}",
            account.account_id_hex, account.label
        );
        assert!(store.keys.lock().unwrap().contains_key(&pq_cred_label));

        home.revert_external_signer_upgrade(&account.label).unwrap();
        store.fail_lookup.store(locked, Ordering::SeqCst);
        home.remove_account(&account.label).unwrap();
        assert!(
            !store.keys.lock().unwrap().contains_key(&pq_cred_label),
            "locked: {locked}"
        );
    }
}

#[test]
fn reused_label_never_adopts_a_wiped_accounts_pq_seed() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemorySecretStore::default());
    let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
    let old = home.create_account("alice").unwrap();
    let old_seed = home.ensure_pq_identity_seed(&old.label).unwrap();
    let old_cred = format!(".pq-identity-mldsa44/{}-{}", old.account_id_hex, old.label);

    // The wipe commits but the vault keeps the old seed.
    store
        .fail_remove_keys
        .lock()
        .unwrap()
        .insert(old_cred.clone());
    assert!(home.remove_account(&old.label).is_err());
    store.fail_remove_keys.lock().unwrap().clear();

    let new = home.create_account("alice").unwrap();
    assert_ne!(new.account_id_hex, old.account_id_hex);
    let new_seed = home.ensure_pq_identity_seed(&new.label).unwrap();
    assert_ne!(new_seed.as_slice(), old_seed.as_slice());

    // The same-label account does not keep the old seed's cleanup pending.
    home.reconcile_pending_credential_cleanups().unwrap();
    assert!(!store.keys.lock().unwrap().contains_key(&old_cred));
}

#[test]
fn wiped_pq_seed_cleanup_survives_an_unfinished_same_label_directory() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemorySecretStore::default());
    let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
    let old = home.create_account("alice").unwrap();
    home.ensure_pq_identity_seed(&old.label).unwrap();
    let old_cred = format!(".pq-identity-mldsa44/{}-{}", old.account_id_hex, old.label);
    store
        .fail_remove_keys
        .lock()
        .unwrap()
        .insert(old_cred.clone());
    assert!(home.remove_account(&old.label).is_err());
    store.fail_remove_keys.lock().unwrap().clear();

    // A create of the same label stopped before `account.json` exists.
    std::fs::create_dir_all(home.account_dir("alice")).unwrap();
    home.reconcile_pending_credential_cleanups().unwrap();
    assert!(!store.keys.lock().unwrap().contains_key(&old_cred));
}

#[test]
fn account_labels_cannot_name_a_credential_directory() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    for label in [
        ".pq-identity-mldsa44",
        ".nip46-client",
        ".external-sqlcipher",
        ".PQ-Identity-MLDSA44",
    ] {
        assert!(matches!(
            home.create_account(label),
            Err(AccountHomeError::InvalidAccountLabel(_))
        ));
    }
}

#[test]
fn restore_account_onboarding_requires_signed_out_and_restores_or_clears() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let user = nostr::prelude::Keys::generate();
    let account = home
        .add_external_signer_account(&user.public_key().to_hex())
        .unwrap();
    home.set_account_onboarding(&account.label, b"{\"v\":1}")
        .unwrap();

    // Active (signed-in) accounts cannot have their onboarding gate cleared or overwritten.
    assert!(matches!(
        home.restore_account_onboarding(&account.label, None),
        Err(AccountHomeError::AccountExists(_))
    ));
    assert_eq!(
        home.account_onboarding(&account.label).unwrap().as_deref(),
        Some(b"{\"v\":1}".as_slice())
    );

    // Once signed out, rollback can restore prior bytes or clear an uncommitted checkpoint.
    home.set_account_signed_out(&account.label, true).unwrap();
    home.restore_account_onboarding(&account.label, Some(b"{\"v\":2}"))
        .unwrap();
    assert_eq!(
        home.account_onboarding(&account.label).unwrap().as_deref(),
        Some(b"{\"v\":2}".as_slice())
    );
    home.restore_account_onboarding(&account.label, None)
        .unwrap();
    assert_eq!(home.account_onboarding(&account.label).unwrap(), None);
}

/// Cheap scrypt cost so building and opening test backups stays fast.
const TEST_NCRYPTSEC_LOG_N: u8 = 4;

fn test_ncryptsec(keys: &nostr::prelude::Keys, passphrase: &str, security: KeySecurity) -> String {
    use nostr::nips::nip19::ToBech32;

    EncryptedSecretKey::new(
        keys.secret_key(),
        passphrase,
        TEST_NCRYPTSEC_LOG_N,
        security,
    )
    .unwrap()
    .to_bech32()
    .unwrap()
}

/// Rewrite the advertised scrypt cost without ever running scrypt at that cost.
fn ncryptsec_with_log_n(ncryptsec: &str, log_n: u8) -> String {
    use nostr::nips::nip19::ToBech32;

    let mut bytes = EncryptedSecretKey::from_bech32(ncryptsec).unwrap().as_vec();
    bytes[1] = log_n;
    EncryptedSecretKey::from_slice(&bytes)
        .unwrap()
        .to_bech32()
        .unwrap()
}

fn assert_no_account_left_behind(home: &AccountHome, keys: &nostr::prelude::Keys) {
    let account_id = keys.public_key().to_hex();
    assert!(home.accounts().unwrap().is_empty());
    assert!(!home.account_dir(&account_id).exists());
}

#[test]
fn account_home_nip49_import_creates_same_account_as_plain_onboarding_import() {
    let plain_dir = tempfile::tempdir().unwrap();
    let plain_home = AccountHome::open(plain_dir.path());
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let keys = nostr::prelude::Keys::generate();
    let ncryptsec = test_ncryptsec(&keys, "test123", KeySecurity::Unknown);

    let plain = plain_home
        .import_nostr_account_for_onboarding(&keys.secret_key().to_secret_hex())
        .unwrap();
    let imported = home
        .import_encrypted_account_for_onboarding(&ncryptsec, "test123")
        .unwrap();

    assert_eq!(imported, plain);
    assert_eq!(
        imported.account().account_id_hex,
        keys.public_key().to_hex()
    );
    assert!(imported.account().local_signing);
    let label = &imported.account().label;
    let setup = home.account_setup_state(label).unwrap().unwrap();
    assert_eq!(setup.kind, AccountSetupKind::InteractiveIdentity);
    assert_eq!(Some(setup), plain_home.account_setup_state(label).unwrap());

    let reopened = AccountHome::open(dir.path());
    assert_eq!(
        reopened.accounts().unwrap(),
        vec![imported.account().clone()]
    );
    assert_eq!(
        reopened
            .load_signing_keys(label)
            .unwrap()
            .secret_key()
            .to_secret_hex(),
        keys.secret_key().to_secret_hex()
    );
}

#[test]
fn account_home_nip49_import_accepts_nfkc_equivalent_passphrase() {
    let keys = nostr::prelude::Keys::generate();
    // Precomposed versus combining-accent spellings, and fullwidth versus ASCII.
    for (encrypted_with, typed) in [
        ("caf\u{e9}", "cafe\u{301}"),
        ("cafe\u{301}", "caf\u{e9}"),
        (
            "test123",
            "\u{ff54}\u{ff45}\u{ff53}\u{ff54}\u{ff11}\u{ff12}\u{ff13}",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        let ncryptsec = test_ncryptsec(&keys, encrypted_with, KeySecurity::Unknown);

        let imported = home
            .import_encrypted_account_for_onboarding(&ncryptsec, typed)
            .unwrap();

        assert_eq!(
            imported.account().account_id_hex,
            keys.public_key().to_hex()
        );
    }
}

#[test]
fn account_home_nip49_import_rejects_wrong_passphrase_without_leaving_account() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let keys = nostr::prelude::Keys::generate();
    let ncryptsec = test_ncryptsec(&keys, "test123", KeySecurity::Weak);

    assert!(matches!(
        home.import_encrypted_account_for_onboarding(&ncryptsec, "not-test123"),
        Err(AccountHomeError::WrongPassphrase)
    ));
    assert_no_account_left_behind(&home, &keys);

    // The failed attempt must not block a corrected retry.
    home.import_encrypted_account_for_onboarding(&ncryptsec, "test123")
        .unwrap();
}

#[test]
fn account_home_nip49_import_rejects_empty_passphrase() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let keys = nostr::prelude::Keys::generate();
    let ncryptsec = test_ncryptsec(&keys, "test123", KeySecurity::Unknown);

    assert!(matches!(
        home.import_encrypted_account_for_onboarding(&ncryptsec, ""),
        Err(AccountHomeError::EmptyPassphrase)
    ));
    assert_no_account_left_behind(&home, &keys);
}

#[test]
fn account_home_nip49_import_rejects_input_that_is_not_ncryptsec() {
    use nostr::nips::nip19::ToBech32;

    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let keys = nostr::prelude::Keys::generate();
    let nsec = keys.secret_key().to_bech32().unwrap();
    let valid = test_ncryptsec(&keys, "test123", KeySecurity::Unknown);
    let truncated = &valid[..valid.len() - 8];

    for input in ["", "garbage", "ncryptsec1garbage", truncated, nsec.as_str()] {
        assert!(matches!(
            home.import_encrypted_account_for_onboarding(input, "test123"),
            Err(AccountHomeError::InvalidEncryptedSecret)
        ));
    }
    assert_no_account_left_behind(&home, &keys);
}

#[test]
fn account_home_nip49_import_rejects_excessive_scrypt_cost() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let keys = nostr::prelude::Keys::generate();
    let ncryptsec = test_ncryptsec(&keys, "test123", KeySecurity::Unknown);

    // 64 and 255 are not computable, so they only pass if the cost is checked
    // before key derivation.
    for log_n in [19, 64, u8::MAX] {
        let expensive = ncryptsec_with_log_n(&ncryptsec, log_n);
        assert!(matches!(
            home.import_encrypted_account_for_onboarding(&expensive, "test123"),
            Err(AccountHomeError::UnsupportedEncryptionCost(value)) if value == log_n
        ));
    }
    assert_no_account_left_behind(&home, &keys);
}

#[test]
fn account_home_nip49_import_preserves_weak_key_security_only_for_weak_backups() {
    for (security, expect_weak) in [
        (KeySecurity::Weak, true),
        (KeySecurity::Medium, false),
        (KeySecurity::Unknown, false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        let keys = nostr::prelude::Keys::generate();
        let ncryptsec = test_ncryptsec(&keys, "test123", security);

        let imported = home
            .import_encrypted_account_for_onboarding(&ncryptsec, "test123")
            .unwrap();

        let reopened = AccountHome::open(dir.path());
        let stored = reopened
            .key_security_byte(&imported.account().label)
            .unwrap();
        assert_eq!(stored == 0x00, expect_weak, "backup marked {security:?}");
    }
}

#[test]
fn account_home_nip49_import_errors_do_not_echo_secrets() {
    use nostr::nips::nip19::ToBech32;

    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let keys = nostr::prelude::Keys::generate();
    let passphrase = "correct-horse-battery-staple";
    let wrong_passphrase = "incorrect-donkey-capacitor";
    let ncryptsec = test_ncryptsec(&keys, passphrase, KeySecurity::Unknown);
    let expensive = ncryptsec_with_log_n(&ncryptsec, 19);
    let nsec = keys.secret_key().to_bech32().unwrap();

    for (input, typed, expected) in [
        (
            ncryptsec.as_str(),
            wrong_passphrase,
            AccountHomeError::WrongPassphrase,
        ),
        (ncryptsec.as_str(), "", AccountHomeError::EmptyPassphrase),
        (
            nsec.as_str(),
            passphrase,
            AccountHomeError::InvalidEncryptedSecret,
        ),
        (
            expensive.as_str(),
            passphrase,
            AccountHomeError::UnsupportedEncryptionCost(19),
        ),
    ] {
        let error = home
            .import_encrypted_account_for_onboarding(input, typed)
            .unwrap_err();
        assert_eq!(
            std::mem::discriminant(&error),
            std::mem::discriminant(&expected)
        );
        let message = error.to_string();
        assert!(!message.contains(input));
        assert!(!message.contains(passphrase));
        assert!(!message.contains(wrong_passphrase));
    }
}

#[test]
fn account_home_nip49_export_imports_into_empty_home() {
    let source_dir = tempfile::tempdir().unwrap();
    let source = AccountHome::open(source_dir.path());
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let created = source.create_nostr_account().unwrap();
    let ncryptsec = source
        .export_encrypted_secret_key(&created.account_id_hex, "test123")
        .unwrap();

    let imported = home
        .import_encrypted_account_for_onboarding(&ncryptsec, "test123")
        .unwrap();

    assert_eq!(imported.account().account_id_hex, created.account_id_hex);
}

#[test]
fn account_home_nip49_export_import_round_trip_keeps_weak_key_security() {
    let source_dir = tempfile::tempdir().unwrap();
    let source = AccountHome::open(source_dir.path());
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let created = source.create_nostr_account().unwrap();
    source
        .mark_key_handled_insecurely(&created.account_id_hex)
        .unwrap();
    let ncryptsec = source
        .export_encrypted_secret_key(&created.account_id_hex, "test123")
        .unwrap();

    let imported = home
        .import_encrypted_account_for_onboarding(&ncryptsec, "test123")
        .unwrap();

    assert_eq!(imported.account().account_id_hex, created.account_id_hex);
    assert_eq!(
        home.key_security_byte(&imported.account().label).unwrap(),
        0x00
    );
}

#[test]
fn account_home_nip49_import_leaves_no_account_when_weak_mark_cannot_be_written() {
    install_mock_keyring();
    let dir = tempfile::tempdir().unwrap();
    let service = "com.marmot.test.nip49-weak-mark-rollback";
    let home = AccountHome::open_with_keychain(dir.path(), service).unwrap();
    let store = KeychainSecretStore::new(service).unwrap();
    let keys = nostr::prelude::Keys::generate();
    let account_id = keys.public_key().to_hex();
    let ncryptsec = test_ncryptsec(&keys, "test123", KeySecurity::Weak);
    // A regular file where the account directory must be created makes the
    // marker write fail on every OS.
    let obstacle = home.account_dir(&account_id);
    std::fs::create_dir_all(obstacle.parent().unwrap()).unwrap();
    std::fs::write(&obstacle, b"not a directory").unwrap();

    assert!(
        home.import_encrypted_account_for_onboarding(&ncryptsec, "test123")
            .is_err()
    );
    assert!(home.accounts().unwrap().is_empty());
    assert!(
        AccountHome::open_with_keychain(dir.path(), service)
            .unwrap()
            .accounts()
            .unwrap()
            .is_empty()
    );

    assert!(
        !store.has_secret_for_account_id(&account_id).unwrap(),
        "failed import must remove the secret it wrote"
    );

    if obstacle.is_file() {
        std::fs::remove_file(&obstacle).unwrap();
    }
    let imported = home
        .import_encrypted_account_for_onboarding(&ncryptsec, "test123")
        .unwrap();
    assert_eq!(imported.account().account_id_hex, account_id);
    assert_eq!(
        home.key_security_byte(&imported.account().label).unwrap(),
        0x00
    );
}

#[test]
fn account_home_nip49_import_rejects_completed_account_without_changing_key_security() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let keys = nostr::prelude::Keys::generate();
    let existing = home
        .import_nostr_account_for_onboarding(&keys.secret_key().to_secret_hex())
        .unwrap();
    let label = &existing.account().label;
    home.complete_account_setup(label).unwrap();
    let before = home.key_security_byte(label).unwrap();
    assert_ne!(before, 0x00);
    // A weak backup, so any write to the existing account would be visible.
    let ncryptsec = test_ncryptsec(&keys, "test123", KeySecurity::Weak);

    assert!(matches!(
        home.import_encrypted_account_for_onboarding(&ncryptsec, "test123"),
        Err(AccountHomeError::AccountExists(account))
            if account == existing.account().account_id_hex
    ));
    assert_eq!(home.key_security_byte(label).unwrap(), before);
    assert_eq!(home.accounts().unwrap(), vec![existing.account().clone()]);
}

#[test]
fn account_home_decrypted_backup_import_matches_idempotent_nsec_import() {
    let plain_dir = tempfile::tempdir().unwrap();
    let plain_home = AccountHome::open(plain_dir.path());
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let keys = nostr::prelude::Keys::generate();
    let ncryptsec = test_ncryptsec(&keys, "test123", KeySecurity::Unknown);
    let backup = AccountHome::decrypt_ncryptsec(&ncryptsec, "test123").unwrap();

    let plain = plain_home
        .import_nostr_account_idempotent(&keys.secret_key().to_secret_hex())
        .unwrap();
    let imported = home.import_decrypted_ncryptsec_idempotent(&backup).unwrap();

    assert_eq!(imported, plain);
    let label = &imported.account().label;
    let setup = home.account_setup_state(label).unwrap().unwrap();
    assert_eq!(setup.kind, AccountSetupKind::ImportedIdentity);
    assert_eq!(Some(setup), plain_home.account_setup_state(label).unwrap());
    assert_eq!(
        home.load_signing_keys(label)
            .unwrap()
            .secret_key()
            .to_secret_hex(),
        keys.secret_key().to_secret_hex()
    );
}

#[test]
fn account_home_decrypted_backup_import_marks_only_weak_backups_through_retries() {
    for (security, expect_weak) in [
        (KeySecurity::Weak, true),
        (KeySecurity::Medium, false),
        (KeySecurity::Unknown, false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        let keys = nostr::prelude::Keys::generate();
        let ncryptsec = test_ncryptsec(&keys, "test123", security);
        let backup = AccountHome::decrypt_ncryptsec(&ncryptsec, "test123").unwrap();

        // The second call resumes the setup the first left unfinished.
        for attempt in 1..=2 {
            let imported = home.import_decrypted_ncryptsec_idempotent(&backup).unwrap();
            let stored = home.key_security_byte(&imported.account().label).unwrap();
            assert_eq!(
                stored == 0x00,
                expect_weak,
                "backup marked {security:?}, attempt {attempt}"
            );
        }
    }
}

#[test]
fn account_home_decrypted_backup_import_leaves_no_account_when_weak_mark_cannot_be_written() {
    install_mock_keyring();
    let dir = tempfile::tempdir().unwrap();
    let service = "com.marmot.test.nip49-decrypted-weak-mark-rollback";
    let home = AccountHome::open_with_keychain(dir.path(), service).unwrap();
    let store = KeychainSecretStore::new(service).unwrap();
    let keys = nostr::prelude::Keys::generate();
    let account_id = keys.public_key().to_hex();
    let ncryptsec = test_ncryptsec(&keys, "test123", KeySecurity::Weak);
    let backup = AccountHome::decrypt_ncryptsec(&ncryptsec, "test123").unwrap();
    // A regular file where the account directory must be created makes the
    // marker write fail on every OS.
    let obstacle = home.account_dir(&account_id);
    std::fs::create_dir_all(obstacle.parent().unwrap()).unwrap();
    std::fs::write(&obstacle, b"not a directory").unwrap();

    assert!(home.import_decrypted_ncryptsec_idempotent(&backup).is_err());
    assert!(home.accounts().unwrap().is_empty());
    assert!(
        !store.has_secret_for_account_id(&account_id).unwrap(),
        "failed import must remove the secret it wrote"
    );

    if obstacle.is_file() {
        std::fs::remove_file(&obstacle).unwrap();
    }
    let imported = home.import_decrypted_ncryptsec_idempotent(&backup).unwrap();
    assert_eq!(
        home.key_security_byte(&imported.account().label).unwrap(),
        0x00
    );
}

#[test]
fn account_home_decrypted_label_import_records_weak_backup() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let keys = nostr::prelude::Keys::generate();
    let ncryptsec = test_ncryptsec(&keys, "test123", KeySecurity::Weak);
    let backup = AccountHome::decrypt_ncryptsec(&ncryptsec, "test123").unwrap();

    let account = home
        .import_decrypted_account_idempotent("restored", &backup)
        .unwrap();

    assert_eq!(account.account_id_hex, keys.public_key().to_hex());
    assert_eq!(home.key_security_byte("restored").unwrap(), 0x00);
    assert_eq!(
        AccountHome::open(dir.path())
            .key_security_byte("restored")
            .unwrap(),
        0x00
    );
}

#[test]
fn account_home_decrypted_label_import_never_raises_weak_key_security() {
    for security in [KeySecurity::Medium, KeySecurity::Unknown] {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        let keys = nostr::prelude::Keys::generate();
        home.import_account_idempotent("restored", &keys.secret_key().to_secret_hex())
            .unwrap();
        home.mark_key_handled_insecurely("restored").unwrap();
        let ncryptsec = test_ncryptsec(&keys, "test123", security);
        let backup = AccountHome::decrypt_ncryptsec(&ncryptsec, "test123").unwrap();

        home.import_decrypted_account_idempotent("restored", &backup)
            .unwrap();

        assert_eq!(
            home.key_security_byte("restored").unwrap(),
            0x00,
            "backup marked {security:?}"
        );
    }
}

/// A real secret-write failure, after the marker and journal were written,
/// rolls the import back: the marker stays, and no record, secret or journal
/// does. A plain-nsec retry keeps 0x00.
#[test]
fn account_home_weak_marker_outlives_failed_secret_write() {
    type Import = fn(&AccountHome, &str) -> AccountHomeResult<()>;
    let encrypted: [(&str, Import); 2] = [
        ("decrypted", |home, ncryptsec| {
            let backup = AccountHome::decrypt_ncryptsec(ncryptsec, "test123")?;
            home.import_decrypted_ncryptsec_idempotent(&backup)
                .map(|_| ())
        }),
        ("onboarding", |home, ncryptsec| {
            home.import_encrypted_account_for_onboarding(ncryptsec, "test123")
                .map(|_| ())
        }),
    ];
    let plain: [(&str, Import); 2] = [
        ("idempotent", |home, secret| {
            home.import_nostr_account_idempotent(secret).map(|_| ())
        }),
        ("onboarding", |home, secret| {
            home.import_nostr_account_for_onboarding(secret).map(|_| ())
        }),
    ];
    for (name, import) in encrypted {
        for (plain_name, plain_import) in plain {
            let case = format!("{name} then plain {plain_name}");
            let dir = tempfile::tempdir().unwrap();
            let store = Arc::new(MemorySecretStore::default());
            let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
            let keys = nostr::prelude::Keys::generate();
            let account_id = keys.public_key().to_hex();
            let ncryptsec = test_ncryptsec(&keys, "test123", KeySecurity::Weak);

            store.reject_write.store(true, Ordering::SeqCst);
            assert!(
                matches!(
                    import(&home, &ncryptsec),
                    Err(AccountHomeError::SecretStore(_))
                ),
                "{case}: the injected write failure must be the error"
            );

            assert_weak_marker_only_survives(&home, &store, &account_id, &case);

            store.reject_write.store(false, Ordering::SeqCst);
            plain_import(&home, &keys.secret_key().to_secret_hex()).unwrap();
            assert_eq!(home.key_security_byte(&account_id).unwrap(), 0x00, "{case}");
        }
    }
}

/// After a rolled-back weak import only the marker file is left for `label`.
fn assert_weak_marker_only_survives(
    home: &AccountHome,
    store: &MemorySecretStore,
    label: &str,
    case: &str,
) {
    let dir = home.account_dir(label);
    let stored: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("key-security.json")).unwrap_or_default())
            .unwrap_or_default();
    assert_eq!(
        stored["key_security_byte"], 0,
        "{case}: rollback must keep the weak marker"
    );
    assert!(home.accounts().unwrap().is_empty(), "{case}: no record");
    assert!(store.keys.lock().unwrap().is_empty(), "{case}: no secret");
    assert!(
        !dir.join(".account-setup.json").exists()
            && !dir.join(".account-setup-context.json").exists(),
        "{case}: no journal"
    );
}

/// Leaves a weak marker under a caller-chosen label by failing the secret write.
fn leave_weak_marker_in(
    home: &AccountHome,
    store: &MemorySecretStore,
    label: &str,
    keys: &nostr::prelude::Keys,
) {
    let backup = AccountHome::decrypt_ncryptsec(
        &test_ncryptsec(keys, "test123", KeySecurity::Weak),
        "test123",
    )
    .unwrap();
    store.reject_write.store(true, Ordering::SeqCst);
    assert!(matches!(
        home.import_decrypted_account_idempotent(label, &backup),
        Err(AccountHomeError::SecretStore(_))
    ));
    store.reject_write.store(false, Ordering::SeqCst);
    assert_weak_marker_only_survives(home, store, label, "label import");
}

#[test]
fn account_home_weak_marker_is_kept_for_the_key_that_wrote_it() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemorySecretStore::default());
    let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
    let keys = nostr::prelude::Keys::generate();
    leave_weak_marker_in(&home, &store, "restored", &keys);

    home.import_account_idempotent("restored", &keys.secret_key().to_secret_hex())
        .unwrap();

    assert_eq!(home.key_security_byte("restored").unwrap(), 0x00);
}

#[test]
fn account_home_weak_marker_is_not_inherited_by_another_key_under_the_same_label() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemorySecretStore::default());
    let home = AccountHome::open_with_secret_store(dir.path(), store.clone());
    let weak = nostr::prelude::Keys::generate();
    let other = nostr::prelude::Keys::generate();
    leave_weak_marker_in(&home, &store, "restored", &weak);

    home.import_account_idempotent("restored", &other.secret_key().to_secret_hex())
        .unwrap();

    assert_eq!(
        home.key_security_byte("restored").unwrap(),
        0x02,
        "another key's leftover marker must not count"
    );
    let exported = home
        .export_encrypted_secret_key("restored", "test123")
        .unwrap();
    let backup = AccountHome::decrypt_ncryptsec(&exported, "test123").unwrap();
    assert!(!backup.key_handled_insecurely());
}

/// A marker written before markers named their key has no key field.
#[test]
fn account_home_weak_marker_without_a_key_field_still_counts_for_its_account() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let marker = home.account_dir("alice").join("key-security.json");
    std::fs::write(&marker, br#"{"key_security_byte":0}"#).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    assert_eq!(home.key_security_byte("alice").unwrap(), 0x00);
    let exported = home
        .export_encrypted_secret_key("alice", "test123")
        .unwrap();
    assert!(
        AccountHome::decrypt_ncryptsec(&exported, "test123")
            .unwrap()
            .key_handled_insecurely()
    );
}
