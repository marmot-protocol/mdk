//! Pre-compromise peer pinning (mdk#4157; `account-identity-proof-v3.md`,
//! "Pre-compromise peer pinning"). Alice pins Bob's `ML-DSA-44` key when she
//! joins his group. Someone else then signs in with Bob's `nsec` and mints a
//! new key, as a forger or a Bob who lost his seed would: Alice does not
//! invite that key, holds its invite, and flags a Commit that adds it, until
//! she confirms it, which adds it to the keys she pinned for Bob.

use super::*;
use crate::PeerPqKeyAlertSource;
#[cfg(feature = "test-policy-overrides")]
use crate::client::read_state::{UploadsInFlight, read_state_channel};
use cgka_traits::app_components::{ML_DSA_44_PUBLIC_KEY_LEN, pq_pubkey_hash};

/// Alice and a Bob on one home, a second Bob holding the same `nsec` on
/// another, sharing one relay.
struct Fixture {
    _alice_dir: tempfile::TempDir,
    _other_dir: tempfile::TempDir,
    relay: Arc<ScriptedPushRelayClient>,
    alice_app: MarmotApp,
    other_app: MarmotApp,
    alice_id: String,
    bob_id: String,
}

impl Fixture {
    fn new() -> Self {
        let alice_dir = tempfile::tempdir().unwrap();
        let other_dir = tempfile::tempdir().unwrap();
        let bob_keys = nostr::prelude::Keys::generate();
        let home = AccountHome::open(alice_dir.path());
        let alice_id = home.create_account("alice").unwrap().account_id_hex;
        let bob_id = home
            .import_account("bob", &bob_keys.secret_key().to_secret_hex())
            .unwrap()
            .account_id_hex;
        AccountHome::open(other_dir.path())
            .import_account("bob", &bob_keys.secret_key().to_secret_hex())
            .unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let app_at = |dir: &tempfile::TempDir| {
            MarmotApp::with_relay_and_config(
                dir.path(),
                "wss://relay.example",
                MarmotAppConfig::white_noise()
                    .with_dev_settlement_quiescence_ms(0)
                    .with_dev_scheduled_convergence_delay_ms(0),
            )
            .with_test_relay_client(relay.clone())
        };
        let alice_app = app_at(&alice_dir);
        let other_app = app_at(&other_dir);
        for app in [&alice_app, &other_app] {
            remember_test_member_inbox(app, &alice_id, "wss://relay.example");
            remember_test_member_inbox(app, &bob_id, "wss://relay.example");
        }
        Self {
            _alice_dir: alice_dir,
            _other_dir: other_dir,
            relay,
            alice_app,
            other_app,
            alice_id,
            bob_id,
        }
    }

    /// Bob makes a group with Alice, and Alice joins it, pinning his key.
    async fn alice_pins_bob(&self, alice: &mut AppClient, cursor: &mut usize) -> GroupId {
        alice.publish_key_package().await.unwrap();
        let mut bob = self.alice_app.client("bob").await.unwrap();
        let group = bob
            .create_group("bob's", &[self.alice_id.as_str()])
            .await
            .unwrap()
            .operation
            .expect("alice is invited");
        deliver_publications(alice, &self.relay, cursor).await;
        alice.accept_group_invite(&group).unwrap();
        assert!(alice.peer_pq_key_alerts().unwrap().is_empty());
        group
    }
}

/// SHA-256 of the key `account_id_hex`'s leaf in `group` carries, in hex.
fn leaf_key_hash_hex(client: &AppClient, group: &GroupId, account_id_hex: &str) -> String {
    let key = client
        .runtime
        .group_member_pq_keys(group, None)
        .unwrap()
        .into_iter()
        .find(|leaf| hex::encode(leaf.member_id.as_slice()) == account_id_hex)
        .and_then(|leaf| leaf.pq_pubkey)
        .expect("the leaf carries 0x8011");
    let key: [u8; ML_DSA_44_PUBLIC_KEY_LEN] = key.as_slice().try_into().unwrap();
    hex::encode(pq_pubkey_hash(&key))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_changed_peer_key_is_not_invited_and_holds_its_invite_until_confirmed() {
    let fixture = Fixture::new();
    let mut alice = fixture.alice_app.client("alice").await.unwrap();
    let mut cursor = 0;
    let bobs_group = fixture.alice_pins_bob(&mut alice, &mut cursor).await;
    let pinned = leaf_key_hash_hex(&alice, &bobs_group, &fixture.bob_id);

    // The other Bob, with a new key, invites Alice.
    alice.publish_key_package().await.unwrap();
    let mut other_bob = fixture.other_app.client("bob").await.unwrap();
    other_bob.publish_key_package().await.unwrap();
    let held = other_bob
        .create_group("other bob's", &[fixture.alice_id.as_str()])
        .await
        .unwrap()
        .operation
        .expect("alice is invited");
    let changed = leaf_key_hash_hex(&other_bob, &held, &fixture.bob_id);
    assert_ne!(changed, pinned);
    deliver_publications(&mut alice, &fixture.relay, &mut cursor).await;
    assert!(matches!(
        alice.accept_group_invite(&held),
        Err(AppError::PeerPqKeyUnconfirmed)
    ));
    // At startup, accepting is served before the group hydrates: the check
    // hydrates it first.
    drop(alice);
    let plane = MarmotRelayPlane::new(None, fixture.relay.clone());
    let mut alice = fixture
        .alice_app
        .local_client_with_relay_plane_and_hydration("alice", &plane, None, true, None)
        .await
        .unwrap();
    assert!(alice.runtime.unhydrated_group_ids().contains(&held));
    assert!(matches!(
        alice.accept_group_invite(&held),
        Err(AppError::PeerPqKeyUnconfirmed)
    ));

    // Inviting Bob, Alice leaves the new key's KeyPackage out and adds the
    // pinned one's.
    let invited = alice
        .create_group("alice's", &[fixture.bob_id.as_str()])
        .await
        .unwrap();
    assert_eq!(invited.member_outcomes[0].selected_device_count, 1);
    let alices = invited.operation.expect("bob is invited");
    assert_eq!(leaf_key_hash_hex(&alice, &alices, &fixture.bob_id), pinned);

    let alerts = alice.peer_pq_key_alerts().unwrap();
    let held_hex = hex::encode(held.as_slice());
    let mut seen: Vec<_> = alerts
        .iter()
        .map(|alert| {
            assert_eq!(alert.account_id_hex, fixture.bob_id);
            assert_eq!(alert.observed_pq_key_hash_hex.as_deref(), Some(&*changed));
            assert_eq!(alert.pinned_pq_key_hash_hex.as_deref(), Some(&*pinned));
            (alert.source, alert.group_id_hex.clone())
        })
        .collect();
    seen.sort_by_key(|(source, _)| *source as u8);
    assert_eq!(
        seen,
        [
            (PeerPqKeyAlertSource::KeyPackage, None),
            (PeerPqKeyAlertSource::Welcome, Some(held_hex)),
        ]
    );

    alice
        .confirm_peer_pq_key(&fixture.bob_id, Some(&changed))
        .unwrap();
    assert!(alice.take_peer_pq_key_alerts_changed());
    // Confirming adds the new key to Bob's set: his leaves with the old key
    // stay unflagged (marmot#562).
    assert!(alice.peer_pq_key_alerts().unwrap().is_empty());
    alice.accept_group_invite(&held).unwrap();
}

/// Applying another member's Commit at once needs the test settlement
/// override.
#[cfg(feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_commit_adding_a_changed_peer_key_raises_an_alert_until_dismissed() {
    let fixture = Fixture::new();
    let carol_id = AccountHome::open(fixture._alice_dir.path())
        .create_account("carol")
        .unwrap()
        .account_id_hex;
    for app in [&fixture.alice_app, &fixture.other_app] {
        remember_test_member_inbox(app, &carol_id, "wss://relay.example");
    }
    let mut alice = fixture.alice_app.client("alice").await.unwrap();
    let mut cursor = 0;
    fixture.alice_pins_bob(&mut alice, &mut cursor).await;

    // Carol pins the other Bob's new key, joining his group.
    let mut carol = fixture.alice_app.client("carol").await.unwrap();
    carol.publish_key_package().await.unwrap();
    let mut other_bob = fixture.other_app.client("bob").await.unwrap();
    let others = other_bob
        .create_group("other bob's", &[carol_id.as_str()])
        .await
        .unwrap()
        .operation
        .expect("carol is invited");
    let mut carol_cursor = 0;
    deliver_publications(&mut carol, &fixture.relay, &mut carol_cursor).await;
    carol.accept_group_invite(&others).unwrap();

    // Carol makes a group with Alice, then adds Bob: his new key.
    alice.publish_key_package().await.unwrap();
    let group = carol
        .create_group("carol's", &[fixture.alice_id.as_str()])
        .await
        .unwrap()
        .operation
        .expect("alice is invited");
    deliver_publications(&mut alice, &fixture.relay, &mut cursor).await;
    alice.accept_group_invite(&group).unwrap();
    // Alice publishes her read state from here, as her worker would between
    // two units.
    alice.start_read_state(read_state_channel().0, UploadsInFlight::default());
    alice.close_read_state_unit();
    alice.publish_read_state_without_oracle();
    let published = alice.subscribe_read_state().unwrap();
    assert!(published.borrow().peer_pq_key_alerts().unwrap().is_empty());
    other_bob.publish_key_package().await.unwrap();
    carol
        .invite_members(&group, &[fixture.bob_id.as_str()])
        .await
        .unwrap()
        .operation
        .expect("bob is invited");
    deliver_publications(&mut alice, &fixture.relay, &mut cursor).await;
    alice.sync().await.unwrap();

    let alerts = alice.peer_pq_key_alerts().unwrap();
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    // The Commit marked every answer, so the next publish holds its alert.
    alice.close_read_state_unit();
    alice.publish_read_state_without_oracle();
    assert_eq!(published.borrow().peer_pq_key_alerts().unwrap(), alerts);
    let alert = &alerts[0];
    assert_eq!(alert.source, PeerPqKeyAlertSource::Commit);
    assert_eq!(alert.account_id_hex, fixture.bob_id);
    assert_eq!(
        alert.group_id_hex.as_deref(),
        Some(hex::encode(group.as_slice()).as_str())
    );
    // Carol left out the old Bob's KeyPackages, against her pin.
    assert!(
        carol
            .peer_pq_key_alerts()
            .unwrap()
            .iter()
            .all(|alert| alert.source == PeerPqKeyAlertSource::KeyPackage)
    );

    // Dismissing hides the alert and keeps Bob's old key pinned.
    let observed = alert.observed_pq_key_hash_hex.clone();
    alice
        .dismiss_peer_pq_key_alert(&fixture.bob_id, observed.as_deref())
        .unwrap();
    assert!(alice.peer_pq_key_alerts().unwrap().is_empty());
    let pins: Vec<_> = alice
        .app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .peer_pq_key_pins(&fixture.bob_id)
        .unwrap()
        .into_iter()
        .map(hex::encode)
        .collect();
    assert_eq!(
        Some(pins),
        alert.pinned_pq_key_hash_hex.clone().map(|pin| vec![pin])
    );
}

/// Hosts read the alerts on every conversation open and invite, so they
/// answer while the worker is inside a long unit (mdk#4819), and an answer
/// the user gives shows in the next read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_key_alerts_answer_while_the_worker_is_held_and_follow_the_users_answers() {
    const WAIT: Duration = Duration::from_secs(5);
    let dir = tempfile::tempdir().unwrap();
    let alice = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    // Bob is pinned to one key, then offers KeyPackages with two others.
    let bob = nostr::prelude::Keys::generate().public_key().to_hex();
    let storage = app.account_storage("alice").unwrap().app_storage();
    for (keys, now) in [(vec![[1; 32]], 1), (vec![[2; 32], [3; 32]], 2)] {
        let packages: Vec<_> = keys
            .into_iter()
            .map(|key| (bob.clone(), Some(key)))
            .collect();
        storage.check_key_package_pq_keys(&packages, now).unwrap();
    }

    let runtime = MarmotAppRuntime::new(app);
    runtime.reconcile_accounts().await.unwrap();
    crate::worker_fences::worker_startup_finished(&runtime, "alice")
        .await
        .unwrap();
    let hold = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_catch_up_barrier(&alice.account_id_hex, hold.clone());
    let catching_up = tokio::spawn({
        let runtime = runtime.clone();
        async move { runtime.catch_up_accounts().await }
    });
    tokio::time::timeout(WAIT, hold.wait())
        .await
        .expect("the catch-up holds the worker");
    let observed = || async {
        tokio::time::timeout(WAIT, runtime.peer_pq_key_alerts("alice"))
            .await
            .expect("the alerts wait for no worker unit")
            .unwrap()
            .into_iter()
            .map(|alert| alert.observed_pq_key_hash_hex.unwrap())
            .collect::<Vec<_>>()
    };
    let [second, third] = [[2; 32], [3; 32]].map(hex::encode::<[u8; 32]>);
    assert_eq!(observed().await, [second.clone(), third.clone()]);
    hold.wait().await;
    catching_up.await.unwrap().unwrap();

    runtime
        .dismiss_peer_pq_key_alert("alice", &bob, Some(&second))
        .await
        .unwrap();
    assert_eq!(observed().await, std::slice::from_ref(&third));
    runtime
        .confirm_peer_pq_key("alice", &bob, Some(&third))
        .await
        .unwrap();
    assert!(observed().await.is_empty());
    runtime.shutdown_and_close().await.unwrap();
}
