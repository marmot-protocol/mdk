//! A client's network-policy save and load follow runtime admission.

use transport_nostr_adapter::network_proxy::{NetworkPolicy, ProxyConfig};

use super::ShutdownTestPhase;
use crate::{AppError, MarmotApp, MarmotAppConfig, NetworkPolicySave};

fn required() -> NetworkPolicy {
    NetworkPolicy::Required(ProxyConfig {
        addr: "127.0.0.1:9050".parse().unwrap(),
        credentials: None,
        tor_egress: false,
    })
}

/// Terminal shutdown marks the runtime stopping before it settles NIP-46
/// work and closes storage. A save or load in that window must be refused
/// rather than admitted by the still-open storage, and must not change the
/// saved policy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_calls_are_refused_once_terminal_shutdown_starts() {
    let temp = tempfile::tempdir().unwrap();
    let app = MarmotApp::try_with_relays_and_account_home_and_config(
        temp.path(),
        Vec::new(),
        marmot_account::AccountHome::open(temp.path()),
        MarmotAppConfig::white_noise(),
    )
    .unwrap();
    let runtime = app.runtime();
    assert_eq!(
        runtime.set_network_policy(&required()).unwrap(),
        NetworkPolicySave::SavedForRestart
    );
    let stall = runtime.stall_shutdown_for_test(ShutdownTestPhase::StorageClose);
    let closing = runtime.clone();
    let shutdown = tokio::spawn(async move { closing.shutdown_and_close().await });
    stall.wait_until_entered().await;
    assert!(!app.storage_is_closed(), "storage is still open");

    assert!(matches!(
        runtime.set_network_policy(&NetworkPolicy::Off),
        Err(AppError::RuntimeStopping)
    ));
    assert!(matches!(
        runtime.load_network_policy(),
        Err(AppError::RuntimeStopping)
    ));

    stall.release();
    shutdown.await.unwrap().unwrap();
    drop(runtime);
    drop(app);
    assert_eq!(
        crate::load_network_policy(temp.path()).unwrap(),
        Some(required())
    );
}
