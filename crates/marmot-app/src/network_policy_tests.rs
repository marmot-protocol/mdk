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

/// A saved endpoint keeps only the address and port. An IPv6 endpoint with a
/// flow label would reload as a different policy and then fail to open the
/// root, so it is rejected before anything is saved or installed.
#[test]
fn an_ipv6_flow_label_is_rejected_before_saving() {
    const TEST: &str = "network_policy_tests::an_ipv6_flow_label_is_rejected_before_saving";
    let Some((_, root)) = step() else {
        let dir = tempfile::tempdir().unwrap();
        run_step(TEST, "run", dir.path());
        return;
    };
    let labelled = NetworkPolicy::Required(ProxyConfig {
        addr: std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
            "2001:db8::1".parse().unwrap(),
            9050,
            7,
            0,
        )),
        credentials: None,
        tor_egress: false,
    });
    assert!(matches!(
        set_network_policy(&root, SERVICE, &labelled),
        Err(crate::AppError::InvalidNetworkPolicy { .. })
    ));
    assert!(!root.join("shared.sqlite3").exists());
    assert_eq!(proxy::installed_network_policy(), None);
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

/// With no saved policy, client construction reads the legacy environment and
/// fails on an invalid value instead of connecting directly. The failure
/// installs nothing, so the host can recover in the same process by saving a
/// valid policy, as the README and changelog document.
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
    let open = || {
        crate::MarmotApp::try_with_relays_and_account_home_and_config(
            &root,
            Vec::new(),
            marmot_account::AccountHome::open(&root),
            crate::MarmotAppConfig::white_noise(),
        )
    };
    let error = open().err().unwrap();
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
    // The same process can now open a client on the corrected root.
    open().unwrap();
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
    let key = key_ref(&root);
    stored(&root)
        .set_network_policy(
            &moved,
            Some(storage_sqlite::NetworkPolicySealing {
                key: &key,
                first: false,
            }),
            &token,
        )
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
/// keychain, or a process whose Android keyring cache predates the key) fails
/// loads and authenticated saves closed. A save never replaces the recorded
/// key, since writing one can overwrite keyring entries another process
/// wrote; resetting the root is the way forward, after which a save creates a
/// new key.
#[test]
fn a_lost_key_fails_saves_closed_until_reset() {
    const TEST: &str = "network_policy_tests::a_lost_key_fails_saves_closed_until_reset";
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
    let saved = stored(&root).network_policy_snapshot().unwrap();
    assert!(matches!(
        set_network_policy(&root, service, &authenticated("again")),
        Err(crate::AppError::NetworkPolicyUnavailable { .. })
    ));
    assert_eq!(stored(&root).network_policy_snapshot().unwrap(), saved);
    assert!(keys.read(&lost.key_id).unwrap().is_none());

    reset_local_root(&root).unwrap();
    set_network_policy(&root, service, &authenticated("again")).unwrap();
    assert_ne!(key_ref(&root), lost);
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

/// A relative account home names the directory it resolved to when the app
/// opened, on every Rust constructor that takes an `AccountHome`. Each
/// directory holds a different account, so reading accounts from the later
/// working directory would list the wrong installation under this root's
/// lease and policy.
#[test]
fn a_relative_account_home_keeps_its_accounts_after_a_working_directory_change() {
    const TEST: &str = "network_policy_tests::a_relative_account_home_keeps_its_accounts_after_a_working_directory_change";
    let Some((step, dir)) = step() else {
        for mode in ["leased", "external", "prepared"] {
            let dir = tempfile::tempdir().unwrap();
            run_step(TEST, mode, dir.path());
        }
        return;
    };
    let (a, b) = (dir.join("a"), dir.join("b"));
    for (parent, label) in [(&a, "alice"), (&b, "bob")] {
        let profile = crate::PreparedMarmotRoot::prepare(&parent.join("profile")).unwrap();
        marmot_account::AccountHome::open(profile.as_path())
            .create_account(label)
            .unwrap();
    }
    std::env::set_current_dir(&a).unwrap();
    let relative = Path::new("profile");
    let home = marmot_account::AccountHome::open(relative);
    let config = crate::MarmotAppConfig::white_noise();
    let app = match step.as_str() {
        "leased" => crate::MarmotApp::try_with_relays_and_account_home_and_config(
            relative,
            Vec::new(),
            home,
            config,
        ),
        "external" => crate::MarmotApp::with_relays_and_account_home_and_config(
            relative,
            Vec::new(),
            home,
            config,
        ),
        "prepared" => crate::MarmotApp::with_prepared_root(
            &crate::PreparedMarmotRoot::prepare(relative).unwrap(),
            Vec::new(),
            home,
            config,
        ),
        other => panic!("unknown step {other}"),
    }
    .unwrap();
    let labels = || {
        app.account_home()
            .accounts()
            .unwrap()
            .into_iter()
            .map(|account| account.label)
            .collect::<Vec<_>>()
    };
    assert_eq!(labels(), ["alice"]);
    std::env::set_current_dir(&b).unwrap();
    assert_eq!(labels(), ["alice"]);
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

/// A root whose permissions the host manages keeps them: loading a policy,
/// installing it and opening a client must not tighten it, whether or not the
/// root already has a shared store. The store's own files stay owner-only.
#[cfg(unix)]
#[test]
fn an_existing_root_keeps_its_permissions() {
    use std::os::unix::fs::PermissionsExt;
    const TEST: &str = "network_policy_tests::an_existing_root_keeps_its_permissions";
    let Some((step, root)) = step() else {
        for step in ["empty", "existing-store"] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("root");
            fs_private::create_dir_all_private(&root).unwrap();
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o750)).unwrap();
            run_step(TEST, step, &root);
        }
        return;
    };
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    if step == "existing-store" {
        // A store with no override, as an earlier client leaves it.
        stored(&root).close().unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o750)).unwrap();
    }
    assert_eq!(load_network_policy(&root).unwrap(), None);
    install_network_policy(&root).unwrap();
    assert_eq!(mode(&root), 0o750);
    if step == "empty" {
        assert!(!root.join("shared.sqlite3").exists());
    }
    let app = crate::MarmotApp::try_with_relays_and_account_home_and_config(
        &root,
        Vec::new(),
        marmot_account::AccountHome::open(&root),
        crate::MarmotAppConfig::white_noise(),
    )
    .unwrap();
    assert_eq!(app.load_network_policy().unwrap(), None);
    app.close_storage().unwrap();
    assert_eq!(mode(&root), 0o750);
    assert_eq!(mode(&root.join("shared.sqlite3")), 0o600);
}

/// The free installer and the prepared root's installer read the root's
/// store, so they take the root's lease like the free load: while another
/// holder, such as a client or a reset wiping the root, owns it exclusively,
/// the call fails before it installs anything. The prepared root's installer
/// takes a shared lease, so a CLI command or daemon holding its own shared
/// lease still installs.
#[test]
fn the_installers_latch_nothing_while_the_root_is_leased() {
    const TEST: &str =
        "network_policy_tests::the_installers_latch_nothing_while_the_root_is_leased";
    let Some((step, root)) = step() else {
        let dir = tempfile::tempdir().unwrap();
        run_step(TEST, "save", dir.path());
        run_step(TEST, "free", dir.path());
        run_step(TEST, "prepared", dir.path());
        return;
    };
    match step.as_str() {
        "save" => {
            set_network_policy(&root, SERVICE, &required()).unwrap();
        }
        "free" => {
            let lease = crate::MarmotRootRuntimeLease::try_acquire(&root).unwrap();
            assert!(matches!(
                install_network_policy(&root),
                Err(crate::AppError::NetworkPolicyUnavailable { .. })
            ));
            assert_eq!(proxy::installed_network_policy(), None);
            drop(lease);
            install_network_policy(&root).unwrap();
            assert_eq!(proxy::installed_network_policy(), Some(Ok(required())));
        }
        "prepared" => {
            let prepared = crate::PreparedMarmotRoot::prepare(&root).unwrap();
            let lease = crate::MarmotRootRuntimeLease::try_acquire(&root).unwrap();
            assert!(matches!(
                prepared.install_network_policy(),
                Err(crate::AppError::NetworkPolicyUnavailable { .. })
            ));
            assert_eq!(proxy::installed_network_policy(), None);
            drop(lease);
            #[cfg(unix)]
            let _shared = crate::MarmotRootRuntimeLease::try_acquire_shared(&root).unwrap();
            prepared.install_network_policy().unwrap();
            assert_eq!(proxy::installed_network_policy(), Some(Ok(required())));
        }
        other => panic!("unknown step {other}"),
    }
}

#[test]
fn a_preleased_root_opens_under_its_exclusive_lease() {
    const TEST: &str = "network_policy_tests::a_preleased_root_opens_under_its_exclusive_lease";
    let Some((step, root)) = step() else {
        let dir = tempfile::tempdir().unwrap();
        run_step(TEST, "save", dir.path());
        run_step(TEST, "open", dir.path());
        return;
    };
    if step == "save" {
        set_network_policy(&root, SERVICE, &required()).unwrap();
        return;
    }
    let prepared = crate::PreparedMarmotRoot::prepare(&root).unwrap();
    let _lease = crate::MarmotRootRuntimeLease::try_acquire(prepared.as_path()).unwrap();
    let home = marmot_account::AccountHome::open(prepared.as_path());
    let _app = crate::MarmotApp::with_prepared_root(
        &prepared,
        Vec::new(),
        home,
        crate::MarmotAppConfig::white_noise(),
    )
    .unwrap();
    assert_eq!(proxy::installed_network_policy(), Some(Ok(required())));
}

/// A reset cut short after removing some files must not let the next launch
/// open the accounts it left with the environment's default policy: the root
/// chose Required, and a reset that may already have removed that choice is
/// not finished. Running the reset again finishes it.
#[test]
fn an_interrupted_reset_blocks_startup_until_it_finishes() {
    const TEST: &str =
        "network_policy_tests::an_interrupted_reset_blocks_startup_until_it_finishes";
    let Some((step, root)) = step() else {
        let dir = tempfile::tempdir().unwrap();
        for step in ["save", "reset", "start", "finish"] {
            run_step(TEST, step, dir.path());
        }
        return;
    };
    let account = root.join("accounts").join("account");
    match step.as_str() {
        "save" => {
            set_network_policy(&root, SERVICE, &required()).unwrap();
            fs_private::create_dir_all_private(&account).unwrap();
            fs_private::write_private(&account.join("account.json"), b"{}").unwrap();
        }
        "reset" => {
            // Remove the shared store first, as `read_dir` may, then stop
            // before the accounts.
            std::fs::remove_file(root.join("shared.sqlite3")).unwrap();
            *crate::network_policy::INTERRUPT_RESET_AT.lock().unwrap() = Some("accounts");
            assert!(reset_local_root(&root).is_err());
            assert!(account.join("account.json").exists());
        }
        "start" => {
            for result in [
                install_network_policy(&root),
                load_network_policy(&root).map(|_| ()),
                set_network_policy(&root, SERVICE, &NetworkPolicy::Off).map(|_| ()),
                crate::MarmotApp::try_with_relays_and_account_home_and_config(
                    &root,
                    Vec::new(),
                    marmot_account::AccountHome::open(&root),
                    crate::MarmotAppConfig::white_noise(),
                )
                .map(|_| ()),
            ] {
                assert!(
                    matches!(
                        result,
                        Err(crate::AppError::NetworkPolicyUnavailable { .. })
                    ),
                    "{result:?}"
                );
            }
            assert_eq!(proxy::installed_network_policy(), None);
            assert!(!root.join("shared.sqlite3").exists());
        }
        "finish" => {
            assert_eq!(
                reset_local_root(&root).unwrap(),
                NetworkPolicyKeyForget::NoKey
            );
            assert!(!root.join("accounts").exists());
            install_network_policy(&root).unwrap();
            assert_eq!(
                proxy::installed_network_policy(),
                Some(Ok(NetworkPolicy::Off))
            );
        }
        other => panic!("unknown step {other}"),
    }
}

/// The reset marks the root before it deletes the key: a reset that stops
/// right after deleting the key, with the shared store and accounts still in
/// place, must still block the next launch. The saved policy needs no key, so
/// without the marker that launch would open the accounts.
#[test]
fn a_reset_stopped_after_forgetting_the_key_blocks_startup() {
    const TEST: &str =
        "network_policy_tests::a_reset_stopped_after_forgetting_the_key_blocks_startup";
    let Some((step, root)) = step() else {
        let dir = tempfile::tempdir().unwrap();
        for step in ["reset", "start", "finish"] {
            run_step(TEST, step, dir.path());
        }
        return;
    };
    install_mock_keyring();
    let service = "mdk-test-network-policy-reset-order";
    let account = root.join("accounts").join("account");
    match step.as_str() {
        "reset" => {
            // The key outlives the credential that needed it.
            set_network_policy(&root, service, &authenticated("user")).unwrap();
            set_network_policy(&root, service, &required()).unwrap();
            let key = key_ref(&root);
            fs_private::create_dir_all_private(&account).unwrap();
            fs_private::write_private(&account.join("account.json"), b"{}").unwrap();

            *crate::network_policy::INTERRUPT_RESET_AT.lock().unwrap() =
                Some(crate::network_policy::RESET_KEY_FORGOTTEN);
            assert!(reset_local_root(&root).is_err());
            let keys = marmot_account::NetworkPolicyKeyStore::new(service).unwrap();
            assert!(keys.read(&key.key_id).unwrap().is_none());
            assert!(root.join("shared.sqlite3").exists());
            assert!(account.join("account.json").exists());
        }
        "start" => {
            for result in [
                install_network_policy(&root),
                crate::PreparedMarmotRoot::prepare(&root)
                    .and_then(|prepared| prepared.install_network_policy()),
                crate::MarmotApp::try_with_relays_and_account_home_and_config(
                    &root,
                    Vec::new(),
                    marmot_account::AccountHome::open(&root),
                    crate::MarmotAppConfig::white_noise(),
                )
                .map(|_| ()),
            ] {
                assert!(
                    matches!(
                        result,
                        Err(crate::AppError::NetworkPolicyUnavailable { .. })
                    ),
                    "{result:?}"
                );
            }
            assert_eq!(proxy::installed_network_policy(), None);
        }
        "finish" => {
            reset_local_root(&root).unwrap();
            assert!(!root.join("accounts").exists());
            assert!(!root.join("shared.sqlite3").exists());
            install_network_policy(&root).unwrap();
            assert_eq!(
                proxy::installed_network_policy(),
                Some(Ok(NetworkPolicy::Off))
            );
        }
        other => panic!("unknown step {other}"),
    }
}

/// A policy row naming another keyring entry is data, not authority. Reset
/// and load must never touch an entry MDK did not generate, such as the
/// account signing key stored under its keychain service and hex account ID.
#[test]
fn a_key_reference_naming_an_account_never_reaches_the_keyring() {
    const TEST: &str =
        "network_policy_tests::a_key_reference_naming_an_account_never_reaches_the_keyring";
    let Some((_, root)) = step() else {
        let dir = tempfile::tempdir().unwrap();
        run_step(TEST, "run", dir.path());
        return;
    };
    install_mock_keyring();
    let service = "mdk-test-network-policy-account";
    let account_id = "ab".repeat(32);
    let signing_key = "cd".repeat(32);
    keyring_core::Entry::new(service, &account_id)
        .unwrap()
        .set_password(&signing_key)
        .unwrap();
    set_network_policy(&root, service, &authenticated("user")).unwrap();
    let connection = rusqlite::Connection::open(root.join("shared.sqlite3")).unwrap();
    connection
        .execute(
            "UPDATE network_policy_key SET key_id = ?1",
            rusqlite::params![account_id],
        )
        .unwrap();
    drop(connection);

    assert!(matches!(
        load_network_policy(&root),
        Err(crate::AppError::NetworkPolicyUnavailable { .. })
    ));
    assert!(matches!(
        set_network_policy(&root, service, &authenticated("other")),
        Err(crate::AppError::NetworkPolicyUnavailable { .. })
    ));
    assert_eq!(
        reset_local_root(&root).unwrap(),
        NetworkPolicyKeyForget::InvalidKeyReference
    );
    assert_eq!(
        keyring_core::Entry::new(service, &account_id)
            .unwrap()
            .get_password()
            .unwrap(),
        signing_key
    );
    assert!(!root.join("shared.sqlite3").exists());
}

/// A pre-existing reset marker may be a hard link to a file outside the
/// root. Resuming the reset must never open it for writing, so the other
/// link keeps its contents. That marker records no confirmed deletion, so
/// whether a key remains is reported as unknown.
#[test]
#[cfg(unix)]
fn resuming_a_reset_leaves_a_hard_linked_marker_target_intact() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let victim = outside.path().join("victim");
    fs_private::write_private(&victim, b"keep me").unwrap();
    std::fs::hard_link(&victim, root.path().join(".marmot-reset-in-progress")).unwrap();

    assert_eq!(
        reset_local_root(root.path()).unwrap(),
        NetworkPolicyKeyForget::RemovalUncertain
    );
    assert_eq!(std::fs::read(&victim).unwrap(), b"keep me");
    assert!(!root.path().join(".marmot-reset-in-progress").exists());
}

/// A marker the reset cannot read as a regular file, such as a directory, a
/// symlink or a file without read permission, must not stop the reset on
/// every retry and leave the root refusing to open. The reset reports the
/// removal as uncertain, finishes, and the root opens afterwards.
#[test]
#[cfg(unix)]
fn a_malformed_marker_cannot_wedge_the_reset() {
    use std::os::unix::fs::PermissionsExt;
    const TEST: &str = "network_policy_tests::a_malformed_marker_cannot_wedge_the_reset";
    let Some((step, root)) = step() else {
        for step in ["directory", "symlink", "unreadable"] {
            let dir = tempfile::tempdir().unwrap();
            run_step(TEST, step, dir.path());
        }
        return;
    };
    let marker = root.join(".marmot-reset-in-progress");
    let outside = root.join("..").join(format!("outside-{step}"));
    match step.as_str() {
        "directory" => {
            fs_private::create_dir_all_private(&marker.join("nested")).unwrap();
        }
        "symlink" => {
            fs_private::write_private(&outside, b"keep me").unwrap();
            std::os::unix::fs::symlink(&outside, &marker).unwrap();
        }
        "unreadable" => {
            fs_private::write_private(&marker, b"").unwrap();
            std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        other => panic!("unknown step {other}"),
    }
    let account = root.join("accounts").join("account");
    fs_private::create_dir_all_private(&account).unwrap();

    assert_eq!(
        reset_local_root(&root).unwrap(),
        NetworkPolicyKeyForget::RemovalUncertain
    );
    assert!(std::fs::symlink_metadata(&marker).is_err());
    assert!(!root.join("accounts").exists());
    if step == "symlink" {
        assert_eq!(std::fs::read(&outside).unwrap(), b"keep me");
        std::fs::remove_file(&outside).unwrap();
    }
    install_network_policy(&root).unwrap();
}

/// Stop a reset partway, then finish what the stopped run would have wiped
/// of the shared store: `read_dir` order is unspecified, so the store may
/// already be gone when an interruption leaves the marker in place.
fn interrupt_reset_after_the_store_goes(root: &Path) {
    let account = root.join("accounts").join("account");
    fs_private::create_dir_all_private(&account).unwrap();
    fs_private::write_private(&account.join("account.json"), b"{}").unwrap();
    *crate::network_policy::INTERRUPT_RESET_AT.lock().unwrap() = Some("accounts");
    assert!(reset_local_root(root).is_err());
    *crate::network_policy::INTERRUPT_RESET_AT.lock().unwrap() = None;
    for name in ["shared.sqlite3", "shared.sqlite3-wal", "shared.sqlite3-shm"] {
        match std::fs::remove_file(root.join(name)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            result => result.unwrap(),
        }
    }
    assert!(root.join(".marmot-reset-in-progress").exists());
    assert!(account.join("account.json").exists());
}

/// A keyring that refuses the delete reports `RemovalFailed`. If that reset
/// stops after wiping the shared store but before clearing its marker, the
/// key can no longer be named; the resumed reset must not report `NoKey`.
#[test]
fn a_resumed_reset_reports_a_key_it_can_no_longer_name() {
    use marmot_account::android_keyring_model::{AndroidKeyringDisk, AndroidKeyringProcess};
    const TEST: &str = "network_policy_tests::a_resumed_reset_reports_a_key_it_can_no_longer_name";
    let Some((_, root)) = step() else {
        let dir = tempfile::tempdir().unwrap();
        run_step(TEST, "run", dir.path());
        return;
    };
    let disk = AndroidKeyringDisk::new();
    run_in(&AndroidKeyringProcess::start(&disk));
    set_network_policy(&root, SERVICE, &authenticated("user")).unwrap();
    disk.fail_commits_after(0);
    interrupt_reset_after_the_store_goes(&root);

    assert_eq!(
        reset_local_root(&root).unwrap(),
        NetworkPolicyKeyForget::RemovalUncertain
    );
    assert!(!root.join("accounts").exists());
    assert!(!root.join(".marmot-reset-in-progress").exists());
    assert!(!root.join("shared.sqlite3").exists());
}

/// A reset whose first attempt confirmed the key deleted, then stopped after
/// wiping the store, resumes with no uncertainty to report.
#[test]
fn a_resumed_reset_after_a_confirmed_delete_reports_no_key() {
    const TEST: &str =
        "network_policy_tests::a_resumed_reset_after_a_confirmed_delete_reports_no_key";
    let Some((_, root)) = step() else {
        let dir = tempfile::tempdir().unwrap();
        run_step(TEST, "run", dir.path());
        return;
    };
    install_mock_keyring();
    let service = "mdk-test-network-policy-resume-confirmed";
    set_network_policy(&root, service, &authenticated("user")).unwrap();
    let key = key_ref(&root);
    interrupt_reset_after_the_store_goes(&root);
    let keys = marmot_account::NetworkPolicyKeyStore::new(service).unwrap();
    assert!(keys.read(&key.key_id).unwrap().is_none());

    assert_eq!(
        reset_local_root(&root).unwrap(),
        NetworkPolicyKeyForget::NoKey
    );
    assert!(!root.join("accounts").exists());
}

/// A Windows directory junction or symlink passes a directory check, and
/// canonicalizing it names its target. Reset must refuse the link rather
/// than wipe the target's contents.
#[test]
#[cfg(windows)]
fn reset_refuses_a_directory_link_and_keeps_its_target() {
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("target");
    std::fs::create_dir(&target).unwrap();
    fs_private::write_private(&target.join("keep"), b"keep me").unwrap();
    let link = outside.path().join("link");
    std::os::windows::fs::symlink_dir(&target, &link).unwrap();

    assert!(reset_local_root(&link).is_err());
    assert_eq!(std::fs::read(target.join("keep")).unwrap(), b"keep me");
}

/// Make `process` this test process's keyring, as if the code ran in it.
fn run_in(process: &std::sync::Arc<marmot_account::android_keyring_model::AndroidKeyringProcess>) {
    marmot_account::android_keyring_model::run_in(process);
}

/// Android's keyring backend writes a process's whole cached copy of a
/// `SharedPreferences` file back on every commit. Each root's key lives in
/// its own file, so a process that started before key A existed loads A's
/// file fresh, reuses A for its save, and a fresh process opens the result.
#[test]
fn a_process_started_before_the_key_reuses_it() {
    use marmot_account::android_keyring_model::{AndroidKeyringDisk, AndroidKeyringProcess};
    const TEST: &str = "network_policy_tests::a_process_started_before_the_key_reuses_it";
    let Some((_, root)) = step() else {
        let dir = tempfile::tempdir().unwrap();
        run_step(TEST, "run", dir.path());
        return;
    };
    let service = "mdk-test-network-policy-stale";
    let disk = AndroidKeyringDisk::new();
    // Started before any key exists, and still running later.
    let stale = AndroidKeyringProcess::start(&disk);
    run_in(&AndroidKeyringProcess::start(&disk));
    set_network_policy(&root, service, &authenticated("first")).unwrap();
    let first = key_ref(&root);

    run_in(&stale);
    set_network_policy(&root, service, &authenticated("second")).unwrap();

    run_in(&AndroidKeyringProcess::start(&disk));
    assert_eq!(key_ref(&root), first);
    assert_eq!(
        load_network_policy(&root).unwrap(),
        Some(authenticated("second"))
    );
}

/// A keyring that keeps refusing to delete the root's key must not leave the
/// reset unfinished: its marker would then refuse the root on every retry.
/// The key protects only credentials the wipe removes, so the reset reports
/// it and finishes, and the root opens afterwards.
#[test]
fn a_keyring_refusing_the_key_delete_still_finishes_the_reset() {
    use marmot_account::android_keyring_model::{AndroidKeyringDisk, AndroidKeyringProcess};
    const TEST: &str =
        "network_policy_tests::a_keyring_refusing_the_key_delete_still_finishes_the_reset";
    let Some((step, root)) = step() else {
        let dir = tempfile::tempdir().unwrap();
        run_step(TEST, "reset", dir.path());
        run_step(TEST, "open", dir.path());
        return;
    };
    if step == "open" {
        install_network_policy(&root).unwrap();
        assert_eq!(
            proxy::installed_network_policy(),
            Some(Ok(NetworkPolicy::Off))
        );
        return;
    }
    let disk = AndroidKeyringDisk::new();
    run_in(&AndroidKeyringProcess::start(&disk));
    set_network_policy(&root, SERVICE, &authenticated("user")).unwrap();
    let account = root.join("accounts").join("account");
    fs_private::create_dir_all_private(&account).unwrap();
    fs_private::write_private(&account.join("account.json"), b"{}").unwrap();

    disk.fail_commits_after(0);
    assert!(matches!(
        reset_local_root(&root).unwrap(),
        NetworkPolicyKeyForget::RemovalFailed(_)
    ));
    assert!(!root.join("accounts").exists());
    assert!(!root.join("shared.sqlite3").exists());
}

#[test]
fn a_stale_android_reset_leaves_another_roots_key_readable() {
    use marmot_account::android_keyring_model::{AndroidKeyringDisk, AndroidKeyringProcess};
    const TEST: &str =
        "network_policy_tests::a_stale_android_reset_leaves_another_roots_key_readable";
    let Some((_, parent)) = step() else {
        let dir = tempfile::tempdir().unwrap();
        run_step(TEST, "run", dir.path());
        return;
    };
    let a = parent.join("a");
    let b = parent.join("b");
    let disk = AndroidKeyringDisk::new();
    let stale = AndroidKeyringProcess::start(&disk);
    run_in(&AndroidKeyringProcess::start(&disk));
    set_network_policy(&a, SERVICE, &authenticated("alice")).unwrap();
    set_network_policy(&b, SERVICE, &authenticated("bob")).unwrap();

    run_in(&stale);
    assert_eq!(
        reset_local_root(&a).unwrap(),
        NetworkPolicyKeyForget::Removed
    );
    run_in(&AndroidKeyringProcess::start(&disk));
    assert_eq!(load_network_policy(&b).unwrap(), Some(authenticated("bob")));
}

/// A first authenticated save whose key write fails to reach disk returns an
/// error and leaves the root on its previous policy, in this process and the
/// next. A retry once the disk accepts writes succeeds without a reset, even
/// from the process whose in-memory keyring copy kept the failed key.
#[test]
fn a_failed_first_key_write_keeps_the_previous_policy_until_a_retry() {
    use marmot_account::android_keyring_model::{AndroidKeyringDisk, AndroidKeyringProcess};
    const TEST: &str =
        "network_policy_tests::a_failed_first_key_write_keeps_the_previous_policy_until_a_retry";
    let Some((_, root)) = step() else {
        let dir = tempfile::tempdir().unwrap();
        run_step(TEST, "run", dir.path());
        return;
    };
    let service = "mdk-test-network-policy-first-write";
    let disk = AndroidKeyringDisk::new();
    let failed = AndroidKeyringProcess::start(&disk);
    run_in(&failed);
    set_network_policy(&root, service, &NetworkPolicy::Off).unwrap();

    disk.fail_commits_after(0);
    assert!(matches!(
        set_network_policy(&root, service, &authenticated("user")),
        Err(crate::AppError::NetworkPolicyUnavailable { .. })
    ));
    assert_eq!(
        load_network_policy(&root).unwrap(),
        Some(NetworkPolicy::Off)
    );
    run_in(&AndroidKeyringProcess::start(&disk));
    assert_eq!(
        load_network_policy(&root).unwrap(),
        Some(NetworkPolicy::Off)
    );

    disk.heal();
    run_in(&failed);
    set_network_policy(&root, service, &authenticated("user")).unwrap();
    run_in(&AndroidKeyringProcess::start(&disk));
    assert_eq!(
        load_network_policy(&root).unwrap(),
        Some(authenticated("user"))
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
