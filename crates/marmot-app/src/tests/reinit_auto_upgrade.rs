//! The app's automatic `ReInit` upgrade policy (mdk#3976 PR 2.3c-2): the
//! tiers each account runtime is given, and `0x8010` advertised only behind
//! the post-quantum rollout gate (#3973). The runtime's own scheduling is
//! `marmot-session`'s; the whole upgrade is the simulator's
//! `public_app_reinit_auto_upgrade` journey.

use super::*;
use cgka_traits::app_components::GROUP_REINIT_COMPONENT_ID;

fn app(dir: &tempfile::TempDir, config: MarmotAppConfig) -> MarmotApp {
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    MarmotApp::with_relay_and_config(dir.path(), "wss://relay.example", config)
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()))
}

/// With the gate off (the default `[0x0001]`), a device advertises no
/// `0x8010`, so no group can find its leaf ready for an upgrade, and its
/// runtime has no suite to upgrade to. The tiers default to 1:1 direct
/// messages only.
#[tokio::test]
async fn the_default_config_advertises_no_reinit_component_and_upgrades_only_direct_messages() {
    let dir = tempfile::tempdir().unwrap();
    let app = app(&dir, MarmotAppConfig::white_noise());
    assert!(
        !app.supported_app_component_ids()
            .contains(&GROUP_REINIT_COMPONENT_ID)
    );
    let client = app.client("alice").await.unwrap();
    assert_eq!(
        client.runtime.supported_ciphersuite_ids(),
        vec![cgka_traits::DEFAULT_CIPHERSUITE_ID]
    );
    assert_eq!(
        client.runtime.reinit_auto_upgrade_tiers(),
        ReInitAutoUpgradeTiers {
            direct_messages: true,
            multi_member_groups: false,
        }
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
#[cfg(feature = "pq-ciphersuites-experimental")]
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
