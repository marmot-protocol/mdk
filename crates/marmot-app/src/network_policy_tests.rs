//! Saved-policy startup tests. The process policy latches once, so each step
//! runs in a fresh child of this test binary, as separate app launches would.

use std::path::Path;

use transport_nostr_adapter::network_proxy::{self as proxy, NetworkPolicy, ProxyConfig};

use crate::network_policy::{
    NetworkPolicyKeyForget, NetworkPolicySave, install_network_policy, load_network_policy,
    reset_local_root, set_network_policy,
};

const STEP: &str = "WN_NETWORK_POLICY_TEST_STEP";
const ROOT: &str = "WN_NETWORK_POLICY_TEST_ROOT";
/// A service no test keyring holds. A policy without credentials never opens it.
const SERVICE: &str = "mdk-test-network-policy-unused";

fn required() -> NetworkPolicy {
    NetworkPolicy::Required(ProxyConfig {
        addr: "127.0.0.1:9050".parse().unwrap(),
        credentials: None,
        tor_egress: false,
    })
}

fn authenticated(username: &str) -> NetworkPolicy {
    NetworkPolicy::Required(ProxyConfig {
        credentials: Some(proxy::Credentials {
            username: zeroize::Zeroizing::new(username.to_owned()),
            password: zeroize::Zeroizing::new("secret".to_owned()),
        }),
        ..match required() {
            NetworkPolicy::Required(proxy) => proxy,
            NetworkPolicy::Off => unreachable!(),
        }
    })
}

/// Tests that store a credential run in one child process with the in-memory
/// mock keyring, so they never touch the platform keyring.
fn install_mock_keyring() {
    if keyring_core::get_default_store().is_none() {
        keyring_core::set_default_store(keyring_core::mock::Store::new().unwrap());
    }
}

fn stored(root: &Path) -> storage_sqlite::SqliteSharedStorage {
    storage_sqlite::SqliteSharedStorage::open(root.join("shared.sqlite3")).unwrap()
}

fn key_ref(root: &Path) -> storage_sqlite::NetworkPolicyKeyRef {
    stored(root).network_policy_key().unwrap().unwrap()
}

/// Run `test` again as a fresh process performing `step` on `root`, clearing
/// every proxy variable the developer's shell might set.
fn run_step(test: &str, step: &str, root: &Path) {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env(STEP, step)
        .env(ROOT, root)
        .env_remove("WN_NETWORK_MODE")
        .env_remove("WN_SOCKS5_PROXY")
        .env_remove("WN_SOCKS5_USERNAME")
        .env_remove("WN_SOCKS5_PASSWORD")
        .env_remove("WN_SOCKS5_TOR")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "step {step}\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn step() -> Option<(String, std::path::PathBuf)> {
    let step = std::env::var(STEP).ok()?;
    Some((step, std::env::var_os(ROOT).unwrap().into()))
}

/// A host may ask what is installed before it opens a client. That read must
/// not latch the environment default, or startup would find Off already
/// routing the process instead of installing the saved Required policy.
#[test]
fn status_before_startup_does_not_block_the_saved_policy() {
    const TEST: &str =
        "network_policy_tests::status_before_startup_does_not_block_the_saved_policy";
    let Some((step, root)) = step() else {
        let dir = tempfile::tempdir().unwrap();
        run_step(TEST, "save", dir.path());
        run_step(TEST, "start", dir.path());
        return;
    };
    match step.as_str() {
        "save" => {
            set_network_policy(&root, SERVICE, &required()).unwrap();
        }
        "start" => {
            assert_eq!(proxy::installed_network_policy(), None);
            assert_eq!(proxy::installed_network_policy(), None);
            install_network_policy(&root).unwrap();
            assert_eq!(proxy::installed_network_policy(), Some(Ok(required())));
        }
        other => panic!("unknown step {other}"),
    }
}

/// Off and an unauthenticated proxy store no credential, so saving and
/// loading them must not depend on the platform keyring. A blank service is
/// rejected by the keyring constructor, which proves it was never opened.
#[test]
fn credential_free_policies_never_open_the_keyring() {
    const TEST: &str = "network_policy_tests::credential_free_policies_never_open_the_keyring";
    let Some((_, root)) = step() else {
        let dir = tempfile::tempdir().unwrap();
        run_step(TEST, "run", dir.path());
        return;
    };
    assert_eq!(
        set_network_policy(&root, "   ", &required()).unwrap(),
        NetworkPolicySave::Installed
    );
    assert_eq!(load_network_policy(&root).unwrap(), Some(required()));
}

/// Moving off an authenticated policy must not depend on the keyring: Off
/// seals nothing, so it saves even when the root's key cannot be read.
#[test]
fn moving_off_a_credential_needs_no_keyring() {
    const TEST: &str = "network_policy_tests::moving_off_a_credential_needs_no_keyring";
    let Some((_, root)) = step() else {
        let dir = tempfile::tempdir().unwrap();
        run_step(TEST, "run", dir.path());
        return;
    };
    install_mock_keyring();
    let service = "mdk-test-network-policy-off";
    set_network_policy(&root, service, &authenticated("user")).unwrap();
    let key = key_ref(&root);
    marmot_account::NetworkPolicyKeyStore::new(service)
        .unwrap()
        .delete(&key.key_id)
        .unwrap();
    assert!(matches!(
        load_network_policy(&root),
        Err(crate::AppError::NetworkPolicyUnavailable { .. })
    ));
    set_network_policy(&root, "   ", &NetworkPolicy::Off).unwrap();
    assert_eq!(
        load_network_policy(&root).unwrap(),
        Some(NetworkPolicy::Off)
    );
}

/// Changing the policy in a running app is the normal case. Once a client
/// has latched one policy, a different one is saved for the next launch rather
/// than refused, and that launch starts from it.
#[test]
fn a_change_after_startup_is_saved_for_the_next_launch() {
    const TEST: &str = "network_policy_tests::a_change_after_startup_is_saved_for_the_next_launch";
    let Some((step, root)) = step() else {
        let dir = tempfile::tempdir().unwrap();
        run_step(TEST, "running", dir.path());
        run_step(TEST, "relaunch", dir.path());
        return;
    };
    match step.as_str() {
        "running" => {
            install_network_policy(&root).unwrap();
            assert_eq!(
                proxy::installed_network_policy(),
                Some(Ok(NetworkPolicy::Off))
            );
            assert_eq!(
                set_network_policy(&root, SERVICE, &required()).unwrap(),
                NetworkPolicySave::SavedForRestart
            );
            // The live route is unchanged until restart; the saved one is new.
            assert_eq!(
                proxy::installed_network_policy(),
                Some(Ok(NetworkPolicy::Off))
            );
            assert_eq!(load_network_policy(&root).unwrap(), Some(required()));
            // Another client opened in this process keeps the live route.
            install_network_policy(&root).unwrap();
            assert_eq!(
                proxy::installed_network_policy(),
                Some(Ok(NetworkPolicy::Off))
            );
            // A later save from another process is not this process's pending
            // change, so opening the root now fails closed.
            storage_sqlite::SqliteSharedStorage::open(root.join("shared.sqlite3"))
                .unwrap()
                .set_network_policy(
                    &storage_sqlite::StoredNetworkPolicy {
                        proxy_endpoint: Some("127.0.0.1:9051".into()),
                        tor_egress: false,
                        sealed_credential: None,
                    },
                    None,
                    "external-save",
                )
                .unwrap();
            assert!(matches!(
                install_network_policy(&root),
                Err(crate::AppError::NetworkPolicyUnavailable { .. })
            ));
            // Saving the live policy back clears the pending change, so a later
            // external save of the same Required policy is not exempt.
            assert_eq!(
                set_network_policy(&root, SERVICE, &required()).unwrap(),
                NetworkPolicySave::SavedForRestart
            );
            assert_eq!(
                set_network_policy(&root, SERVICE, &NetworkPolicy::Off).unwrap(),
                NetworkPolicySave::Installed
            );
            storage_sqlite::SqliteSharedStorage::open(root.join("shared.sqlite3"))
                .unwrap()
                .set_network_policy(
                    &storage_sqlite::StoredNetworkPolicy {
                        proxy_endpoint: Some("127.0.0.1:9050".into()),
                        tor_egress: false,
                        sealed_credential: None,
                    },
                    None,
                    "external-save",
                )
                .unwrap();
            assert!(matches!(
                install_network_policy(&root),
                Err(crate::AppError::NetworkPolicyUnavailable { .. })
            ));
            // The exemption belongs to one save, not one policy value. After
            // this process saves Required for restart, another process
            // replaces it and then saves the identical Required again: that
            // later save is not this process's, so the root fails closed.
            assert_eq!(
                set_network_policy(&root, SERVICE, &required()).unwrap(),
                NetworkPolicySave::SavedForRestart
            );
            let external =
                storage_sqlite::SqliteSharedStorage::open(root.join("shared.sqlite3")).unwrap();
            for endpoint in ["127.0.0.1:9051", "127.0.0.1:9050"] {
                external
                    .set_network_policy(
                        &storage_sqlite::StoredNetworkPolicy {
                            proxy_endpoint: Some(endpoint.into()),
                            tor_egress: false,
                            sealed_credential: None,
                        },
                        None,
                        "external-save",
                    )
                    .unwrap();
            }
            assert_eq!(load_network_policy(&root).unwrap(), Some(required()));
            assert!(matches!(
                install_network_policy(&root),
                Err(crate::AppError::NetworkPolicyUnavailable { .. })
            ));
            // Restore this process's pending save for the relaunch step.
            assert_eq!(
                set_network_policy(&root, SERVICE, &required()).unwrap(),
                NetworkPolicySave::SavedForRestart
            );
            install_network_policy(&root).unwrap();
        }
        "relaunch" => {
            install_network_policy(&root).unwrap();
            assert_eq!(proxy::installed_network_policy(), Some(Ok(required())));
        }
        other => panic!("unknown step {other}"),
    }
}

/// A process routing by one policy must not open a root that saved another,
/// unless this process saved it there for restart: its clients would route by
/// a policy the root never chose.
#[test]
fn a_root_saved_elsewhere_with_another_policy_fails_closed() {
    const TEST: &str =
        "network_policy_tests::a_root_saved_elsewhere_with_another_policy_fails_closed";
    let Some((step, root)) = step() else {
        let dir = tempfile::tempdir().unwrap();
        run_step(TEST, "save", dir.path());
        run_step(TEST, "open", dir.path());
        return;
    };
    match step.as_str() {
        "save" => {
            set_network_policy(&root, SERVICE, &required()).unwrap();
        }
        "open" => {
            proxy::set_network_policy(&NetworkPolicy::Off).unwrap();
            assert!(matches!(
                install_network_policy(&root),
                Err(crate::AppError::NetworkPolicyUnavailable { .. })
            ));
            assert_eq!(
                proxy::installed_network_policy(),
                Some(Ok(NetworkPolicy::Off))
            );
        }
        other => panic!("unknown step {other}"),
    }
}

/// With no saved policy, startup latches the legacy environment and fails on
/// an invalid value instead of connecting directly.
#[test]
fn invalid_environment_fails_startup_without_a_saved_policy() {
    const TEST: &str =
        "network_policy_tests::invalid_environment_fails_startup_without_a_saved_policy";
    if std::env::var_os(STEP).is_none() {
        let dir = tempfile::tempdir().unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture"])
            .env(STEP, "run")
            .env(ROOT, dir.path())
            .env_remove("WN_NETWORK_MODE")
            .env("WN_SOCKS5_PROXY", "proxy.example:9050")
            .env_remove("WN_SOCKS5_USERNAME")
            .env_remove("WN_SOCKS5_PASSWORD")
            .env_remove("WN_SOCKS5_TOR")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let (_, root) = step().unwrap();
    let error = install_network_policy(&root).unwrap_err();
    assert!(
        matches!(&error, crate::AppError::Io(io) if io.kind() == std::io::ErrorKind::InvalidInput),
        "{error:?}"
    );
    // The failure latches nothing, so fixing the policy needs no restart.
    assert_eq!(proxy::installed_network_policy(), None);
    assert_eq!(
        set_network_policy(&root, SERVICE, &required()).unwrap(),
        NetworkPolicySave::Installed
    );
    install_network_policy(&root).unwrap();
    assert_eq!(proxy::installed_network_policy(), Some(Ok(required())));
}

/// A process routing by one policy must not open a root with no saved policy
/// whose environment selects another: that root's choice is the fallback.
#[test]
fn a_root_without_a_saved_policy_must_match_the_environment() {
    const TEST: &str =
        "network_policy_tests::a_root_without_a_saved_policy_must_match_the_environment";
    if std::env::var_os(STEP).is_none() {
        let dir = tempfile::tempdir().unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture"])
            .env(STEP, "run")
            .env(ROOT, dir.path())
            .env_remove("WN_NETWORK_MODE")
            .env("WN_SOCKS5_PROXY", "127.0.0.1:9050")
            .env_remove("WN_SOCKS5_USERNAME")
            .env_remove("WN_SOCKS5_PASSWORD")
            .env_remove("WN_SOCKS5_TOR")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let (_, root) = step().unwrap();
    proxy::set_network_policy(&NetworkPolicy::Off).unwrap();
    assert!(matches!(
        install_network_policy(&root),
        Err(crate::AppError::NetworkPolicyUnavailable { .. })
    ));
    assert_eq!(
        proxy::installed_network_policy(),
        Some(Ok(NetworkPolicy::Off))
    );
}

/// A host reloading the saved policy to prefill its settings must learn that
/// credentials are saved. Credentials are sealed in the root's store under one
/// key the keyring holds, so later saves write and delete no keyring entries,
/// and the key is read from the service that created it, not the opener's.
#[test]
fn credentials_are_sealed_under_one_key_from_the_creating_service() {
    const TEST: &str =
        "network_policy_tests::credentials_are_sealed_under_one_key_from_the_creating_service";
    let Some((_, root)) = step() else {
        let dir = tempfile::tempdir().unwrap();
        run_step(TEST, "run", dir.path());
        return;
    };
    install_mock_keyring();
    let writer = "mdk-test-network-policy-writer";
    let first = authenticated("first-user");
    set_network_policy(&root, writer, &first).unwrap();
    assert_eq!(load_network_policy(&root).unwrap(), Some(first));
    let key = key_ref(&root);
    assert_eq!(key.service, writer);

    // Nothing secret is stored in plaintext.
    let sealed = stored(&root).network_policy().unwrap().unwrap();
    let ciphertext = sealed.sealed_credential.unwrap().ciphertext;
    assert!(
        !ciphertext
            .windows(b"first-user".len())
            .any(|w| w == b"first-user")
    );

    // A later save under another service reuses the root's key.
    let second = authenticated("second-user");
    set_network_policy(&root, "mdk-test-network-policy-other", &second).unwrap();
    assert_eq!(key_ref(&root), key);
    assert_eq!(load_network_policy(&root).unwrap(), Some(second));
}

/// A missing key, or a sealed credential that does not open with the root's
/// key, is a failure, never direct mode or an unauthenticated proxy.
#[test]
fn a_missing_key_or_tampered_credential_fails_closed() {
    const TEST: &str = "network_policy_tests::a_missing_key_or_tampered_credential_fails_closed";
    let Some((_, root)) = step() else {
        let dir = tempfile::tempdir().unwrap();
        run_step(TEST, "run", dir.path());
        return;
    };
    install_mock_keyring();
    let service = "mdk-test-network-policy-tamper";
    set_network_policy(&root, service, &authenticated("user")).unwrap();

    // Moving the sealed credential to another endpoint breaks its binding.
    let (mut moved, token) = stored(&root).network_policy_save().unwrap().unwrap();
    moved.proxy_endpoint = Some("127.0.0.1:9051".into());
    stored(&root)
        .set_network_policy(&moved, Some(&key_ref(&root)), &token)
        .unwrap();
    assert!(matches!(
        load_network_policy(&root),
        Err(crate::AppError::NetworkPolicyUnavailable { .. })
    ));

    set_network_policy(&root, service, &authenticated("user")).unwrap();
    let key = key_ref(&root);
    marmot_account::NetworkPolicyKeyStore::new(service)
        .unwrap()
        .delete(&key.key_id)
        .unwrap();
    assert!(matches!(
        load_network_policy(&root),
        Err(crate::AppError::NetworkPolicyUnavailable { .. })
    ));
    // The first save installed its policy in this process; opening the root
    // still has to read the saved policy, and fails without the key.
    assert!(matches!(
        install_network_policy(&root),
        Err(crate::AppError::NetworkPolicyUnavailable { .. })
    ));
}

/// Resetting a root removes its keyring key first, so nothing of the policy
/// outlives the root's files, and a root without a key needs no keyring.
#[test]
fn forgetting_the_key_removes_it_from_the_keyring() {
    const TEST: &str = "network_policy_tests::forgetting_the_key_removes_it_from_the_keyring";
    let Some((_, root)) = step() else {
        let dir = tempfile::tempdir().unwrap();
        run_step(TEST, "run", dir.path());
        return;
    };
    install_mock_keyring();
    let missing = root.join("never-created");
    assert_eq!(
        reset_local_root(&missing).unwrap(),
        NetworkPolicyKeyForget::NoKey
    );
    assert!(!missing.exists());

    let service = "mdk-test-network-policy-forget";
    set_network_policy(&root, service, &required()).unwrap();
    assert_eq!(
        reset_local_root(&root).unwrap(),
        NetworkPolicyKeyForget::NoKey
    );

    set_network_policy(&root, service, &authenticated("user")).unwrap();
    let key = key_ref(&root);
    let keys = marmot_account::NetworkPolicyKeyStore::new(service).unwrap();
    assert!(keys.read(&key.key_id).unwrap().is_some());
    assert_eq!(
        reset_local_root(&root).unwrap(),
        NetworkPolicyKeyForget::Removed
    );
    assert!(keys.read(&key.key_id).unwrap().is_none());
    assert!(!root.join("shared.sqlite3").exists());
}

/// A shared store that cannot be read must not block wiping the root: the
/// key cannot be named, so the caller is told one may remain.
#[test]
fn forgetting_reports_an_unreadable_store_instead_of_failing() {
    let dir = tempfile::tempdir().unwrap();
    fs_private::write_private(&dir.path().join("shared.sqlite3"), b"not a database").unwrap();
    assert!(matches!(
        reset_local_root(dir.path()).unwrap(),
        NetworkPolicyKeyForget::StoreUnreadable(_)
    ));
}

/// A key lost from the keyring (a restore without keychain items, a cleared
/// keychain) fails loads closed, but must not strand the root: entering the
/// credentials again replaces the key, and the policy loads again.
#[test]
fn a_lost_key_is_replaced_by_the_next_authenticated_save() {
    const TEST: &str =
        "network_policy_tests::a_lost_key_is_replaced_by_the_next_authenticated_save";
    let Some((_, root)) = step() else {
        let dir = tempfile::tempdir().unwrap();
        run_step(TEST, "run", dir.path());
        return;
    };
    install_mock_keyring();
    let service = "mdk-test-network-policy-lost";
    set_network_policy(&root, service, &authenticated("user")).unwrap();
    let lost = key_ref(&root);
    let keys = marmot_account::NetworkPolicyKeyStore::new(service).unwrap();
    keys.delete(&lost.key_id).unwrap();
    assert!(matches!(
        load_network_policy(&root),
        Err(crate::AppError::NetworkPolicyUnavailable { .. })
    ));

    set_network_policy(&root, service, &authenticated("again")).unwrap();
    let replaced = key_ref(&root);
    assert_ne!(replaced, lost);
    assert!(keys.read(&replaced.key_id).unwrap().is_some());
    assert_eq!(
        load_network_policy(&root).unwrap(),
        Some(authenticated("again"))
    );
}

/// The free save is for a root with no client open. With a client holding the
/// root's lease it refuses, so a client's close never misses a save.
#[test]
fn a_free_save_refuses_while_a_client_holds_the_root() {
    const TEST: &str = "network_policy_tests::a_free_save_refuses_while_a_client_holds_the_root";
    let Some((_, root)) = step() else {
        let dir = tempfile::tempdir().unwrap();
        run_step(TEST, "run", dir.path());
        return;
    };
    let lease = crate::MarmotRootRuntimeLease::try_acquire(&root).unwrap();
    assert!(matches!(
        set_network_policy(&root, SERVICE, &required()),
        Err(crate::AppError::NetworkPolicyUnavailable { .. })
    ));
    assert!(matches!(
        load_network_policy(&root),
        Err(crate::AppError::NetworkPolicyUnavailable { .. })
    ));
    drop(lease);
    assert_eq!(load_network_policy(&root).unwrap(), None);
    set_network_policy(&root, SERVICE, &required()).unwrap();
}

/// A save on an open client holds that client's storage admission, so closing
/// its storage waits for the save and a save after the close is refused. A
/// host told storage is closed knows no save still holds the root.
#[test]
fn an_open_client_saves_through_its_storage_lifecycle() {
    const TEST: &str = "network_policy_tests::an_open_client_saves_through_its_storage_lifecycle";
    let Some((_, root)) = step() else {
        let dir = tempfile::tempdir().unwrap();
        run_step(TEST, "run", dir.path());
        return;
    };
    let app = crate::MarmotApp::try_with_relays_and_account_home_and_config(
        &root,
        Vec::new(),
        marmot_account::AccountHome::open(&root),
        crate::MarmotAppConfig::white_noise(),
    )
    .unwrap();
    // The app installed Off for this process, so Required waits for restart.
    assert_eq!(
        app.set_network_policy(&required()).unwrap(),
        NetworkPolicySave::SavedForRestart
    );
    assert_eq!(app.load_network_policy().unwrap(), Some(required()));
    // A free save or load while the client holds the root is refused: its
    // own connection would be invisible to the client's close.
    assert!(set_network_policy(&root, SERVICE, &NetworkPolicy::Off).is_err());
    assert!(load_network_policy(&root).is_err());
    app.close_storage().unwrap();
    assert!(app.set_network_policy(&NetworkPolicy::Off).is_err());
    assert!(app.load_network_policy().is_err());
    drop(app);
    assert_eq!(load_network_policy(&root).unwrap(), Some(required()));
}

#[test]
fn an_open_client_save_survives_a_working_directory_change() {
    const TEST: &str =
        "network_policy_tests::an_open_client_save_survives_a_working_directory_change";
    let Some((step, root)) = step() else {
        for mode in ["leased", "external", "external-cold"] {
            let dir = tempfile::tempdir().unwrap();
            run_step(TEST, mode, dir.path());
        }
        return;
    };
    let other = root.join("other");
    fs_private::create_missing_dirs_private(&other).unwrap();
    std::env::set_current_dir(&root).unwrap();
    let open = |path: &Path| {
        crate::MarmotApp::try_with_relays_and_account_home_and_config(
            path,
            Vec::new(),
            marmot_account::AccountHome::open(path),
            crate::MarmotAppConfig::white_noise(),
        )
    };
    let relative = Path::new("profile");
    let app = if step.starts_with("external") {
        install_network_policy(relative).unwrap();
        crate::MarmotApp::with_relays_and_account_home_and_config(
            relative,
            Vec::new(),
            marmot_account::AccountHome::open(relative),
            crate::MarmotAppConfig::white_noise(),
        )
        .unwrap()
    } else {
        open(relative).unwrap()
    };
    if step != "external-cold" {
        assert_eq!(app.load_network_policy().unwrap(), None);
    }

    std::env::set_current_dir(&other).unwrap();
    assert_eq!(
        app.set_network_policy(&required()).unwrap(),
        NetworkPolicySave::SavedForRestart
    );
    app.close_storage().unwrap();
    assert!(!other.join("profile").exists());
    let reopened = open(&root.join("profile")).unwrap();
    assert_eq!(reopened.load_network_policy().unwrap(), Some(required()));
}

/// A save racing the app's close must finish or be refused, never deadlock:
/// the close's writer must not queue between two read acquisitions of the
/// save, which starts with the shared store not yet opened.
#[test]
fn a_save_racing_close_finishes_or_is_refused() {
    const TEST: &str = "network_policy_tests::a_save_racing_close_finishes_or_is_refused";
    let Some((_, root)) = step() else {
        for _ in 0..8 {
            let dir = tempfile::tempdir().unwrap();
            run_step(TEST, "run", dir.path());
        }
        return;
    };
    let app = crate::MarmotApp::try_with_relays_and_account_home_and_config(
        &root,
        Vec::new(),
        marmot_account::AccountHome::open(&root),
        crate::MarmotAppConfig::white_noise(),
    )
    .unwrap();
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let saver = app.clone();
    let closer = app.clone();
    let save = std::thread::spawn(move || {
        started_tx.send(()).unwrap();
        let result = saver.set_network_policy(&required()).map(|_| ());
        done_tx.send(()).unwrap();
        result
    });
    // Start close once the save thread is running so the two race on storage admission.
    let close = std::thread::spawn(move || {
        started_rx.recv().unwrap();
        std::thread::yield_now();
        closer.close_storage()
    });
    done_rx
        .recv_timeout(std::time::Duration::from_secs(20))
        .expect("the save deadlocked with close_storage");
    close.join().unwrap().unwrap();
    // Either order is fine: saved before the close, or refused by it.
    let _ = save.join().unwrap();
    assert!(app.storage_is_closed());
}

/// A root whose permissions the host manages keeps them: loading a policy
/// from a root with nothing saved must not tighten it or create the store.
#[cfg(unix)]
#[test]
fn an_existing_root_keeps_its_permissions() {
    use std::os::unix::fs::PermissionsExt;
    const TEST: &str = "network_policy_tests::an_existing_root_keeps_its_permissions";
    let Some((_, root)) = step() else {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs_private::create_dir_all_private(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o750)).unwrap();
        run_step(TEST, "run", &root);
        return;
    };
    assert_eq!(load_network_policy(&root).unwrap(), None);
    install_network_policy(&root).unwrap();
    assert!(!root.join("shared.sqlite3").exists());
    assert_eq!(
        std::fs::metadata(&root).unwrap().permissions().mode() & 0o777,
        0o750
    );
}

/// A reset must leave an exclusively owned root and its saved policy intact.
#[test]
fn reset_refuses_while_a_client_holds_the_root() {
    const TEST: &str = "network_policy_tests::reset_refuses_while_a_client_holds_the_root";
    let Some((_, root)) = step() else {
        let dir = tempfile::tempdir().unwrap();
        run_step(TEST, "run", dir.path());
        return;
    };
    set_network_policy(&root, SERVICE, &NetworkPolicy::Off).unwrap();
    let lease = crate::MarmotRootRuntimeLease::try_acquire(&root).unwrap();
    assert!(matches!(
        reset_local_root(&root),
        Err(crate::AppError::RuntimeBusy)
    ));
    drop(lease);
    assert_eq!(
        load_network_policy(&root).unwrap(),
        Some(NetworkPolicy::Off)
    );
    assert_eq!(
        reset_local_root(&root).unwrap(),
        NetworkPolicyKeyForget::NoKey
    );
}

#[cfg(unix)]
#[test]
fn shared_cli_leases_coexist_but_exclude_reset() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("settings.json");
    fs_private::write_private(&data, b"{}").unwrap();
    let command = crate::MarmotRootRuntimeLease::try_acquire_shared(root.path()).unwrap();
    let daemon = crate::MarmotRootRuntimeLease::try_acquire_shared(root.path()).unwrap();
    drop(command);

    assert!(matches!(
        reset_local_root(root.path()),
        Err(crate::AppError::RuntimeBusy)
    ));
    assert!(data.is_file());
    drop(daemon);
    reset_local_root(root.path()).unwrap();
    assert!(!data.exists());
}
