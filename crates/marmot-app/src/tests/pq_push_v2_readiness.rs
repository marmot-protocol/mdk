//! Push coexistence on group creation
//! (`app-components/account-identity-proof-v3.md`, "Push-notification
//! readiness note"): until the host requires push-v2-only groups, a new group
//! between dual-proof members keeps `{0x8009}` so push v1 and push v2 both
//! keep working, its leaves still carry `0x8011`, and an admin can enable
//! `0x8011` later.

use super::*;
use cgka_traits::app_components::{
    ACCOUNT_IDENTITY_PROOF_COMPONENT_ID, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
    APP_COMPONENTS_COMPONENT_ID, decode_components_list,
};

fn required_components(client: &AppClient, group: &GroupId) -> Vec<u16> {
    let raw = client
        .runtime
        .app_component(group, APP_COMPONENTS_COMPONENT_ID)
        .unwrap()
        .expect("group requires an app_components list");
    decode_components_list(&raw).unwrap().into_iter().collect()
}

/// Alice creates a group with Bob from apps built with `config`.
async fn create_dual_proof_group(
    alice_dir: &tempfile::TempDir,
    bob_dir: &tempfile::TempDir,
    config: impl Fn() -> MarmotAppConfig,
) -> (AppClient, GroupId) {
    AccountHome::open(alice_dir.path())
        .create_account("alice")
        .unwrap();
    let bob = AccountHome::open(bob_dir.path())
        .create_account("bob")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let alice_app =
        MarmotApp::with_relay_and_config(alice_dir.path(), "wss://relay.example", config())
            .with_test_relay_client(relay.clone());
    let bob_app = MarmotApp::with_relay_and_config(bob_dir.path(), "wss://relay.example", config())
        .with_test_relay_client(relay.clone());
    remember_test_member_inbox(&alice_app, &bob.account_id_hex, "wss://relay.example");
    {
        let mut bob_client = bob_app.client("bob").await.unwrap();
        bob_client.run_due_maintenance().await.unwrap();
    }
    let mut alice = alice_app.client("alice").await.unwrap();
    assert!(alice.runtime.advertises_push_v2());
    let group = alice
        .create_group("pq readiness", &[&bob.account_id_hex])
        .await
        .unwrap()
        .operation
        .expect("group created");
    let leaves = alice.runtime.group_member_pq_keys(&group, None).unwrap();
    assert_eq!(leaves.len(), 2);
    assert!(
        leaves
            .iter()
            .all(|leaf| leaf.carries_v2 && leaf.carries_v3 && leaf.advertises_push_v2),
        "every founding leaf carries both proofs and push v2: {leaves:?}"
    );
    (alice, group)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_push_v2_only_host_creates_0x8011_groups() {
    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let (alice, group) = create_dual_proof_group(&alice_dir, &bob_dir, || {
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID])
            .with_require_push_v2_only(true)
    })
    .await;
    assert_eq!(
        alice.runtime.group_ciphersuite_id(&group).unwrap(),
        cgka_traits::DEFAULT_CIPHERSUITE_ID
    );
    let required = required_components(&alice, &group);
    assert!(required.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));
    assert!(!required.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dual_proof_group_keeps_0x8009_for_push_v1_and_can_enable_0x8011() {
    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    // Classical pin: push v1 runs in classical groups only. The
    // post-quantum half is
    // `a_post_quantum_group_between_dual_proof_members_requires_0x8011`.
    let (mut alice, group) = create_dual_proof_group(&alice_dir, &bob_dir, || {
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID])
    })
    .await;

    let required = required_components(&alice, &group);
    assert!(required.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));
    assert!(
        !required.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID),
        "until the host requires push v2 only, the group must not require 0x8011: {required:?}"
    );

    alice
        .runtime
        .enable_account_identity_proof_v3_with_audit_context(
            &group,
            true,
            AppClient::local_human_action_context(
                "enable_account_identity_proof_v3",
                Vec::new(),
                vec![ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID],
                None,
            ),
        )
        .await
        .unwrap();
    let required = required_components(&alice, &group);
    assert!(required.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID));
    assert!(!required.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));
}

/// mdk#4235: a post-quantum group is push-v2-only whatever it requires, so a
/// create on `0x0020` among dual-proof members is not pinned to `{0x8009}`
/// and takes the engine default, `{0x8011}`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_post_quantum_group_between_dual_proof_members_requires_0x8011() {
    const PQ_SUITE: u16 = 0x0020;
    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let (alice, group) = create_dual_proof_group(&alice_dir, &bob_dir, || {
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE])
    })
    .await;
    assert_eq!(
        alice.runtime.group_ciphersuite_id(&group).unwrap(),
        PQ_SUITE
    );
    let required = required_components(&alice, &group);
    assert!(
        required.contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID),
        "a post-quantum group must require 0x8011: {required:?}"
    );
    assert!(!required.contains(&ACCOUNT_IDENTITY_PROOF_COMPONENT_ID));
}
