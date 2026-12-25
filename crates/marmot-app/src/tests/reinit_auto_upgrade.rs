//! The app's automatic `ReInit` upgrade policy (mdk#3976 PR 2.3c-2): the
//! tiers each account runtime is given, and `0x8010` advertised only by a
//! device configured for a post-quantum suite (the default since #3973). The runtime's own scheduling is
//! `marmot-session`'s; the whole upgrade is the simulator's
//! `public_app_reinit_auto_upgrade` journey.

use super::*;
use cgka_traits::app_components::GROUP_REINIT_COMPONENT_ID;

fn app(dir: &tempfile::TempDir, config: MarmotAppConfig) -> MarmotApp {
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    MarmotApp::with_relays_and_account_home_and_config(
        dir.path(),
        vec!["wss://relay.example".to_owned()],
        home,
        config,
    )
    .unwrap()
    .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()))
}

/// The default configuration operates `0x0020` (#3973), so a device
/// advertises `0x8010` and its runtime can upgrade to that suite; a device
/// configured for `[0x0001]` alone advertises no `0x8010`, so no group finds
/// its leaf ready for an upgrade. Both tiers default on, so the configured
/// suites alone decide whether anything upgrades.
#[tokio::test]
async fn the_default_config_advertises_the_reinit_component_and_enables_both_tiers() {
    let dir = tempfile::tempdir().unwrap();
    let default_app = app(&dir, MarmotAppConfig::white_noise());
    assert!(
        default_app
            .supported_app_component_ids()
            .contains(&GROUP_REINIT_COMPONENT_ID)
    );
    let client = default_app.client("alice").await.unwrap();
    assert_eq!(
        client.runtime.supported_ciphersuite_ids(),
        vec![cgka_traits::DEFAULT_CIPHERSUITE_ID, 0x0020]
    );
    assert_eq!(
        client.runtime.reinit_auto_upgrade_tiers(),
        ReInitAutoUpgradeTiers::all()
    );

    let classical_dir = tempfile::tempdir().unwrap();
    let classical = app(
        &classical_dir,
        MarmotAppConfig::white_noise()
            .with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID]),
    );
    assert!(
        !classical
            .supported_app_component_ids()
            .contains(&GROUP_REINIT_COMPONENT_ID)
    );
}

/// Each tier is switched on its own: whatever the configuration says reaches
/// the account runtime that schedules the upgrades.
#[tokio::test]
async fn configured_tiers_reach_the_account_runtime() {
    for (direct_messages, multi_member_groups) in
        [(false, false), (true, false), (false, true), (true, true)]
    {
        let tiers = ReInitAutoUpgradeTiers {
            direct_messages,
            multi_member_groups,
        };
        let dir = tempfile::tempdir().unwrap();
        let app = app(
            &dir,
            MarmotAppConfig::white_noise().with_reinit_auto_upgrade_tiers(tiers),
        );
        let client = app.client("alice").await.unwrap();
        assert_eq!(client.runtime.reinit_auto_upgrade_tiers(), tiers);
    }
}

/// With the gate on, a device advertises `0x8010`, which every leaf of a
/// group needs before an admin asks it for upgrade offers.
#[test]
fn a_device_configured_for_a_post_quantum_suite_advertises_the_reinit_component() {
    let dir = tempfile::tempdir().unwrap();
    let app = app(
        &dir,
        MarmotAppConfig::white_noise()
            .with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID, 0x0020]),
    );
    assert!(
        app.supported_app_component_ids()
            .contains(&GROUP_REINIT_COMPONENT_ID)
    );
}

/// mdk#4199: an automatic upgrade may commit a group whose inline Phase 2
/// Welcome is too large for its relays only when the ratchet tree can go on
/// Blossom, so the runtime learns whether the deployment has an endpoint it
/// may upload to. A loopback endpoint counts only where the app allows one,
/// and one no canonical `blossom-v1` locator can name (an upper-case host or
/// a default port) not at all.
#[tokio::test]
async fn a_deployment_blossom_endpoint_lets_phase_2_take_the_tree_by_reference() {
    let loopback = || vec!["http://127.0.0.1:9".to_owned()];
    for (endpoints, allow_loopback, by_reference) in [
        (
            MarmotDeployment::white_noise().new_group_media_endpoints,
            false,
            true,
        ),
        (Vec::new(), false, false),
        (loopback(), false, false),
        (loopback(), true, true),
        (vec!["https://BLOSSOM.example:443".to_owned()], false, false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let app = app(
            &dir,
            MarmotAppConfig::white_noise()
                .with_deployment(MarmotDeployment {
                    new_group_media_endpoints: endpoints.clone(),
                    ..MarmotDeployment::white_noise()
                })
                .with_allow_loopback_blob_endpoints(allow_loopback),
        );
        let client = app.client("alice").await.unwrap();
        assert_eq!(
            client
                .runtime
                .has_deployment_ratchet_tree_upload_endpoints(),
            by_reference,
            "{endpoints:?}, loopback allowed: {allow_loopback}"
        );
    }
}
