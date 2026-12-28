//! Push-token re-share after a merged member add (mdk#2604). A member added
//! after a device's last token share cannot read that share, so every device
//! with a registration shares again once it merges the add.

use super::canonical_membership::{deliver_new, published_key_package};
use super::pq_welcome::LocalBlossomServer;
use super::*;
use base64::Engine as _;
use cgka_traits::engine::SendIntent;
use std::collections::BTreeSet;
use std::str::FromStr as _;

const RELAY: &str = "wss://relay.example";

/// Classical pin: these suites cover push v1 (`kind 446` token gossip),
/// which runs in classical groups only. A `0x0020` group is push-v2-only
/// (#4236), so on the shipped post-quantum default these devices would
/// found groups push v1 never reaches.
fn push_v1_config() -> MarmotAppConfig {
    MarmotAppConfig::white_noise()
        .with_dev_settlement_quiescence_ms(0)
        .with_dev_scheduled_convergence_delay_ms(0)
        .with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID])
}

/// A classical device app on `relay`; see [`push_v1_config`].
pub(super) fn app_at(dir: &tempfile::TempDir, relay: Arc<ScriptedPushRelayClient>) -> MarmotApp {
    MarmotApp::with_relay_and_config(dir.path(), RELAY, push_v1_config())
        .with_test_relay_client(relay)
}

/// One device of a test account, with its own read position on the shared relay.
pub(super) struct Device {
    pub(super) label: String,
    pub(super) account_id_hex: String,
    pub(super) client: AppClient,
    pub(super) cursor: usize,
}

impl Device {
    pub(super) async fn create(home: &AccountHome, app: &MarmotApp, label: &str) -> Self {
        let account = home.create_account(label).unwrap();
        remember_test_member_inbox(app, &account.account_id_hex, RELAY);
        Self::open(app, label, &account.account_id_hex, 0).await
    }

    pub(super) async fn open(
        app: &MarmotApp,
        label: &str,
        account_id_hex: &str,
        cursor: usize,
    ) -> Self {
        let mut client = app.client(label).await.unwrap();
        // Zero inviter snapshot jitter in the shared non-timing push fixture;
        // dedicated snapshot jitter tests restore PushAnnounceTiming::default().
        client.push_announce_timing.snapshot_jitter_max = std::time::Duration::ZERO;
        client.publish_key_package().await.unwrap();
        client.sync().await.unwrap();
        Self {
            label: label.to_owned(),
            account_id_hex: account_id_hex.to_owned(),
            client,
            cursor,
        }
    }

    pub(super) async fn reopen(self) -> Self {
        let Self {
            label,
            account_id_hex,
            client,
            cursor,
        } = self;
        let app = client.app.clone();
        drop(client);
        Self::open(&app, &label, &account_id_hex, cursor).await
    }

    pub(super) async fn invite(&mut self, group: &GroupId, members: &[&str]) {
        self.client
            .invite_members(group, members)
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
    }

    pub(super) async fn receive(&mut self, relay: &ScriptedPushRelayClient) {
        deliver_new(&mut self.client, relay, &mut self.cursor).await;
        self.client.sync().await.unwrap();
    }

    /// This device can fetch from now on and has settled, so it announces as
    /// soon as it owes one.
    pub(super) async fn can_fetch(&mut self) {
        self.client.test_push_device_can_fetch = Some(true);
        self.client.push_announce_timing.catch_up_settle = std::time::Duration::ZERO;
        self.client.advance_push_join_windows().await;
    }

    pub(super) async fn join(&mut self, relay: &ScriptedPushRelayClient, group: &GroupId) {
        self.receive(relay).await;
        // A Welcome too large to go inline names its ratchet tree on Blossom.
        self.client
            .drive_ratchet_tree_fetches_for_test()
            .await
            .unwrap();
        self.client.accept_group_invite(group).unwrap();
    }

    pub(super) fn register(
        &self,
        raw_token: &str,
        server: &nostr::prelude::Keys,
    ) -> PushRegistration {
        let app = &self.client.app;
        app.set_native_push_enabled(&self.label, true).unwrap();
        app.upsert_push_registration(
            &self.label,
            PushPlatform::Fcm,
            raw_token,
            &server.public_key().to_hex(),
            Some(RELAY.to_owned()),
        )
        .unwrap()
    }

    fn registration(&self) -> PushRegistration {
        self.client
            .app
            .push_registration(&self.label)
            .unwrap()
            .unwrap()
    }

    pub(super) async fn share(&mut self) -> PushRegistrationShareOutcome {
        self.client.share_push_registration().await.unwrap()
    }

    /// The account worker's retry of whatever push gossip this device owes;
    /// true while some of it remains owed.
    async fn retry(&mut self) -> bool {
        self.client
            .retry_pending_push_registration_shares_best_effort()
            .await
    }

    /// How many messages for `group` no relay has taken yet.
    fn waiting_messages(&self, group: &GroupId) -> usize {
        self.client
            .runtime
            .outbound_fanouts_for_group(group)
            .unwrap()
            .iter()
            .filter(|fanout| fanout.outcome().accepted_targets == 0)
            .count()
    }

    /// A push pass while a durable send waits for the worker.
    pub(super) async fn push_pass_beside_a_waiting_send(&mut self) {
        self.client.waiting_send = Some(Arc::new(|| Box::pin(std::future::ready(()))));
        self.client
            .retry_pending_push_registration_shares_best_effort()
            .await;
        self.client.waiting_send = None;
    }

    /// Groups queued for the current registration revision.
    fn pending_shares(&self) -> Vec<String> {
        let registration = self.registration();
        self.client
            .app
            .pending_push_registration_shares(
                &self.label,
                &registration.token_fingerprint,
                registration.updated_at_ms,
            )
            .unwrap()
    }

    pub(super) fn leaf(&self, group: &GroupId) -> (String, u32) {
        (
            self.account_id_hex.clone(),
            self.client.runtime.own_leaf_index(group).unwrap(),
        )
    }

    /// A second connection to this device's database, for injecting faults.
    pub(super) fn raw_connection(&self) -> rusqlite::Connection {
        account_connection(&self.client.app, &self.label)
    }

    /// `(member, leaf)` of every token record this device holds for `group`,
    /// its own record included.
    pub(super) fn token_leaves(&self, group: &GroupId) -> BTreeSet<(String, u32)> {
        self.client
            .app
            .group_push_tokens(&self.label, &hex::encode(group.as_slice()))
            .unwrap()
            .into_iter()
            .map(|record| (record.member_id_hex, record.leaf_index))
            .collect()
    }
}

/// Provider tokens carried by the notification triggers published since `from`.
fn trigger_tokens(
    relay: &ScriptedPushRelayClient,
    from: usize,
    server: &nostr::prelude::Keys,
) -> BTreeSet<Vec<u8>> {
    let server_hex = server.public_key().to_hex();
    let server_secret =
        secp256k1::SecretKey::from_str(&server.secret_key().to_secret_hex()).unwrap();
    relay.published_events.lock().unwrap()[from..]
        .iter()
        .filter(|event| {
            event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP
                && event.tags.iter().any(|tag| {
                    tag.first().is_some_and(|name| name == "p") && tag.get(1) == Some(&server_hex)
                })
        })
        .flat_map(|event| {
            let event = event.to_verified_nostr_event().unwrap();
            let gift = nostr::nips::nip59::extract_rumor(server, &event).unwrap();
            BASE64_STANDARD
                .decode(gift.rumor.content)
                .unwrap()
                .as_chunks::<{ notifications::PUSH_ENCRYPTED_TOKEN_LEN }>()
                .0
                .iter()
                // Anything that does not decrypt to a token is padding.
                .filter_map(|blob| {
                    notifications::decrypt_push_token_for_test(blob, &server_secret).ok()
                })
                .map(|(_, token)| token)
                .collect::<Vec<_>>()
        })
        .collect()
}

pub(super) fn group_message_count(relay: &ScriptedPushRelayClient) -> usize {
    relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|event| event.kind == transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE)
        .count()
}

/// Alice and Bob share tokens in a two-member group; Carol and Dave are not
/// yet members.
pub(super) struct Fixture {
    pub(super) _dir: tempfile::TempDir,
    pub(super) relay: Arc<ScriptedPushRelayClient>,
    pub(super) server: nostr::prelude::Keys,
    pub(super) group: GroupId,
    pub(super) alice: Device,
    pub(super) bob: Device,
    pub(super) carol: Device,
    pub(super) dave: Device,
    _blossom: Option<LocalBlossomServer>,
}

impl Fixture {
    pub(super) async fn new() -> Self {
        Self::with_app(app_at).await
    }

    /// The fixture whose devices wait `ms` for a group's Commits to settle,
    /// so a Commit received from a peer holds back this device's own.
    pub(super) async fn with_settlement_quiescence_ms(ms: u64) -> (Self, ManualSessionClock) {
        let clock = ManualSessionClock::from_system_now();
        let app_clock = clock.clone();
        let fixture = Self::with_app(|dir, relay| {
            MarmotApp::with_relay_and_config(
                dir.path(),
                RELAY,
                push_v1_config().with_dev_settlement_quiescence_ms(ms),
            )
            .with_test_relay_client(relay)
            .with_session_clock_for_test(app_clock)
        })
        .await;
        (fixture, clock)
    }

    /// The fixture whose devices put a ratchet tree too large for an inline
    /// Welcome on a loopback Blossom server, as White Noise's media servers
    /// hold it, and fetch it before joining.
    pub(super) async fn with_blossom() -> Self {
        let blossom = LocalBlossomServer::start().await;
        let deployment = MarmotDeployment {
            new_group_media_endpoints: vec![blossom.base_url()],
            ..MarmotDeployment::white_noise()
        };
        let mut fx = Self::with_app(|dir, relay| {
            MarmotApp::with_relay_and_config(
                dir.path(),
                RELAY,
                push_v1_config()
                    .with_deployment(deployment)
                    .with_allow_loopback_blob_endpoints(true),
            )
            .with_test_relay_client(relay)
        })
        .await;
        fx._blossom = Some(blossom);
        fx
    }

    async fn with_app(
        app_at: impl FnOnce(&tempfile::TempDir, Arc<ScriptedPushRelayClient>) -> MarmotApp,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let app = app_at(&dir, relay.clone());
        let server = nostr::prelude::Keys::generate();
        let mut alice = Device::create(&home, &app, "alice").await;
        let mut bob = Device::create(&home, &app, "bob").await;
        let carol = Device::create(&home, &app, "carol").await;
        let dave = Device::create(&home, &app, "dave").await;
        let group = alice
            .client
            .create_group("push re-share", &[&bob.account_id_hex])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        bob.join(&relay, &group).await;
        // The creator's catch-up has run by the time it shares.
        alice.can_fetch().await;
        alice.register("alice-token", &server);
        bob.register("bob-token", &server);
        assert_eq!(alice.share().await.succeeded_groups, 1);
        assert_eq!(bob.share().await.succeeded_groups, 1);
        alice.receive(&relay).await;
        bob.receive(&relay).await;
        let both = BTreeSet::from([alice.leaf(&group), bob.leaf(&group)]);
        assert_eq!(alice.token_leaves(&group), both);
        assert_eq!(bob.token_leaves(&group), both);
        Self {
            _dir: dir,
            relay,
            server,
            group,
            alice,
            bob,
            carol,
            dave,
            _blossom: None,
        }
    }

    pub(super) fn group_hex(&self) -> String {
        hex::encode(self.group.as_slice())
    }
}

/// The issue's basic case: tokens shared before an add reach the new member,
/// and the new member's next trigger wakes the earlier members.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn member_added_after_token_shares_learns_every_existing_token() {
    let mut fx = Fixture::new().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let alice_shared = fx.alice.registration();
    assert!(
        fx.alice.pending_shares().is_empty(),
        "the shared revision is complete"
    );

    fx.alice
        .invite(&group, &[fx.carol.account_id_hex.as_str()])
        .await;
    // The completed revision is queued again, not treated as already done.
    assert_eq!(fx.alice.pending_shares(), vec![fx.group_hex()]);
    fx.bob.receive(&relay).await;
    assert_eq!(fx.bob.pending_shares(), vec![fx.group_hex()]);

    fx.carol.join(&relay, &group).await;
    fx.carol.register("carol-token", &fx.server);
    for device in [&mut fx.alice, &mut fx.bob, &mut fx.carol] {
        let outcome = device.share().await;
        assert_eq!(outcome.attempted_groups, 1);
        assert_eq!(outcome.succeeded_groups, 1);
        assert_eq!(outcome.pending_groups, 0);
    }
    assert_eq!(
        fx.alice.registration().updated_at_ms,
        alice_shared.updated_at_ms,
        "the re-share republishes the same registration revision"
    );

    fx.carol.receive(&relay).await;
    let everyone = BTreeSet::from([
        fx.alice.leaf(&group),
        fx.bob.leaf(&group),
        fx.carol.leaf(&group),
    ]);
    assert_eq!(fx.carol.token_leaves(&group), everyone);

    let before = relay.published_events.lock().unwrap().len();
    fx.carol.client.send(&group, b"wake up").await.unwrap();
    assert_eq!(
        trigger_tokens(&relay, before, &fx.server),
        BTreeSet::from([b"alice-token".to_vec(), b"bob-token".to_vec()]),
    );
}

/// A member offline during two adds shares once after catching up past both,
/// and only merged adds queue a share.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_member_shares_once_after_catching_up_past_every_add() {
    let mut fx = Fixture::new().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();

    // A relay rejects the add's Commit, so it never merges.
    relay.reject_next_publish();
    assert!(
        fx.alice
            .client
            .invite_members(&group, &[fx.carol.account_id_hex.as_str()])
            .await
            .is_err()
    );
    assert!(
        fx.alice.pending_shares().is_empty(),
        "an add that never merged queues nothing"
    );

    // Bob is offline: he reads nothing while Alice adds Carol, then Dave.
    fx.alice
        .invite(&group, &[fx.carol.account_id_hex.as_str()])
        .await;
    fx.alice
        .invite(&group, &[fx.dave.account_id_hex.as_str()])
        .await;
    assert_eq!(fx.alice.pending_shares(), vec![fx.group_hex()]);
    assert_eq!(fx.alice.share().await.succeeded_groups, 1);
    fx.carol.join(&relay, &group).await;
    fx.carol.receive(&relay).await;
    assert!(
        !fx.carol.token_leaves(&group).contains(&fx.bob.leaf(&group)),
        "Bob has not shared since Carol joined"
    );

    fx.bob.receive(&relay).await;
    assert_eq!(
        fx.bob.pending_shares(),
        vec![fx.group_hex()],
        "both adds collapse into one share"
    );
    let before = group_message_count(&relay);
    let outcome = fx.bob.share().await;
    assert_eq!(outcome.attempted_groups, 1);
    assert_eq!(outcome.succeeded_groups, 1);
    assert_eq!(group_message_count(&relay) - before, 1);

    fx.carol.receive(&relay).await;
    fx.dave.join(&relay, &group).await;
    for device in [&fx.carol, &fx.dave] {
        let leaves = device.token_leaves(&group);
        assert!(leaves.contains(&fx.alice.leaf(&group)));
        assert!(leaves.contains(&fx.bob.leaf(&group)));
    }
}

/// While a share or removal waits in the group's outbox, a retry adds no copy
/// of it (mdk#5101). One queued since goes out at once, as for a changed token,
/// and what the outbox sent late is shared once more, then settled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retry_adds_no_copy_beside_a_waiting_share_or_removal() {
    for unanswered in [false, true] {
        let (mut fx, clock) = Fixture::with_settlement_quiescence_ms(0).await;
        let relay = fx.relay.clone();
        let group = fx.group.clone();
        if unanswered {
            relay.fail_publishes_as_possibly_exposed();
        } else {
            relay.fail_publishes_as_unavailable();
        }
        let mut copies = Vec::new();
        for change in 0..3 {
            if change < 2 {
                fx.alice.register(&format!("changed-{change}"), &fx.server);
            } else {
                fx.alice
                    .client
                    .app
                    .set_native_push_enabled(&fx.alice.label, false)
                    .unwrap();
            }
            for _ in 0..3 {
                clock.advance_secs(1);
                assert!(fx.alice.retry().await, "still owed");
                copies.push(fx.alice.waiting_messages(&group));
            }
        }
        // The first share brings the two parts of the announce it owes.
        assert_eq!(copies, [3, 3, 3, 4, 4, 4, 5, 5, 5], "{unanswered}");

        relay.allow_publishes();
        send_retained(&mut fx.alice.client, &group).await;
        assert_eq!(fx.alice.waiting_messages(&group), 0);
        assert!(!fx.alice.retry().await, "settled");
        fx.bob.receive(&relay).await;
        assert_eq!(
            fx.bob.token_leaves(&group),
            BTreeSet::from([fx.bob.leaf(&group)])
        );
    }
}

/// A share that fails to queue after this device's own add is retried, not
/// lost: own commands see member adds only once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_share_queue_after_own_add_is_retried() {
    let mut fx = Fixture::new().await;
    let group = fx.group.clone();
    let connection = fx.alice.raw_connection();
    connection
        .execute_batch(
            "CREATE TRIGGER fail_share_queue BEFORE INSERT ON pending_push_registration_shares
             BEGIN SELECT RAISE(FAIL, 'injected share queue failure'); END;",
        )
        .unwrap();
    fx.alice
        .invite(&group, &[fx.carol.account_id_hex.as_str()])
        .await;
    assert!(fx.alice.pending_shares().is_empty());
    // The add also owes the group a push snapshot, which is pending work.
    assert!(fx.alice.client.take_queued_push_registration_share());
    fx.alice.client.retry_pending_member_add_push_shares();
    assert!(fx.alice.pending_shares().is_empty());
    assert!(!fx.alice.client.take_queued_push_registration_share());

    connection
        .execute_batch("DROP TRIGGER fail_share_queue")
        .unwrap();
    fx.alice.client.retry_pending_member_add_push_shares();
    assert_eq!(fx.alice.pending_shares(), vec![fx.group_hex()]);
    assert!(fx.alice.client.take_queued_push_registration_share());
    assert!(fx.alice.client.pending_member_add_push_shares.is_empty());
}

/// A Commit that branch selection re-adopts after withdrawing it may restore
/// an add without a fresh `MemberAdded`, so its group is shared with again on
/// both the projection seam and the command boundary.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn readopted_commit_queues_a_share() {
    let mut fx = Fixture::new().await;
    let revalidated = cgka_traits::engine::GroupEvent::GroupStateRevalidated {
        group_id: fx.group.clone(),
        epoch: cgka_traits::EpochId(1),
        revalidated_commit_id: MessageId::new(vec![7; 32]),
    };
    fx.alice
        .client
        .observe_event_projection_effects(&revalidated, &mut SyncSummary::default())
        .unwrap();
    assert_eq!(fx.alice.pending_shares(), vec![fx.group_hex()]);
    assert!(fx.alice.client.take_queued_push_registration_share());

    fx.bob
        .client
        .queue_push_registration_shares_for_member_adds(std::slice::from_ref(&revalidated));
    assert_eq!(fx.bob.pending_shares(), vec![fx.group_hex()]);
    assert!(fx.bob.client.take_queued_push_registration_share());
}

/// The one-time upgrade repair queues every joined group again, so a member
/// that joined before the fix learns every token after the devices restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upgrade_repair_reaches_members_who_joined_before_the_fix() {
    let Fixture {
        _dir,
        relay,
        server,
        group,
        mut alice,
        mut bob,
        mut carol,
        ..
    } = Fixture::new().await;
    let group_hex = hex::encode(group.as_slice());
    alice.invite(&group, &[carol.account_id_hex.as_str()]).await;
    bob.receive(&relay).await;
    // Model a pre-fix device: the add queued no share.
    for device in [&alice, &bob] {
        let registration = device.registration();
        assert!(
            device
                .client
                .app
                .complete_push_registration_share(
                    &device.label,
                    &group_hex,
                    &registration.token_fingerprint,
                    registration.updated_at_ms,
                )
                .unwrap()
        );
    }
    carol.join(&relay, &group).await;
    carol.register("carol-token", &server);
    carol.share().await;
    carol.receive(&relay).await;
    assert_eq!(
        carol.token_leaves(&group),
        BTreeSet::from([carol.leaf(&group)])
    );

    // Upgrade: the repair runs at open (twice here, to show a rerun is
    // harmless) and the restarted devices drain what it queued.
    let app = alice.client.app.clone();
    let reopened = [
        (
            alice.label.clone(),
            alice.account_id_hex.clone(),
            alice.cursor,
        ),
        (bob.label.clone(), bob.account_id_hex.clone(), bob.cursor),
    ];
    drop(alice);
    drop(bob);
    for (label, _, _) in &reopened {
        let storage = app.account_storage(label).unwrap().app_storage();
        storage.rerun_push_token_reshare_repair_for_test().unwrap();
        storage.rerun_push_token_reshare_repair_for_test().unwrap();
    }
    let mut leaves = BTreeSet::from([carol.leaf(&group)]);
    for (label, account_id_hex, cursor) in reopened {
        let mut device = Device::open(&app, &label, &account_id_hex, cursor).await;
        assert_eq!(device.pending_shares(), vec![group_hex.clone()]);
        assert!(
            !device
                .client
                .retry_pending_push_registration_shares_best_effort()
                .await
        );
        leaves.insert(device.leaf(&group));
    }
    carol.receive(&relay).await;
    assert_eq!(carol.token_leaves(&group), leaves);
}

/// Each device of an account re-shares its own leaf's record, so a new member
/// holds one record per sibling leaf.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sibling_devices_reshare_their_own_records() {
    let mut fx = Fixture::new().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let sibling_dir = tempfile::tempdir().unwrap();
    let bob_secret = fx
        .bob
        .client
        .app
        .account_home()
        .load_signing_keys(&fx.bob.label)
        .unwrap()
        .secret_key()
        .to_secret_hex();
    let sibling_home = AccountHome::open(sibling_dir.path());
    sibling_home
        .import_account(&fx.bob.label, &bob_secret)
        .unwrap();
    crate::tests::share_account_pq_key(
        &fx.bob.client.app.account_home(),
        &sibling_home,
        &fx.bob.label,
    );
    let sibling_app = app_at(&sibling_dir, relay.clone());
    let tablet_cursor = relay.published_events.lock().unwrap().len();
    let mut tablet = Device::open(
        &sibling_app,
        &fx.bob.label,
        &fx.bob.account_id_hex,
        tablet_cursor,
    )
    .await;
    let key_package = published_key_package(&mut tablet.client, &relay).await;
    let effects = fx
        .alice
        .client
        .runtime
        .send(SendIntent::Invite {
            group_id: group.clone(),
            key_packages: vec![key_package],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    fx.alice
        .client
        .observe_drained_session_events(&effects)
        .await
        .unwrap();
    tablet.join(&relay, &group).await;
    fx.bob.receive(&relay).await;
    tablet.register("bob-tablet-token", &fx.server);
    assert_eq!(tablet.share().await.succeeded_groups, 1);
    assert_ne!(tablet.leaf(&group), fx.bob.leaf(&group));

    fx.alice
        .invite(&group, &[fx.carol.account_id_hex.as_str()])
        .await;
    fx.bob.receive(&relay).await;
    tablet.receive(&relay).await;
    fx.carol.join(&relay, &group).await;
    for device in [&mut fx.alice, &mut fx.bob, &mut tablet] {
        assert_eq!(device.share().await.succeeded_groups, 1);
    }
    fx.carol.receive(&relay).await;
    let carol_records = fx
        .carol
        .client
        .app
        .group_push_tokens(&fx.carol.label, &fx.group_hex())
        .unwrap()
        .into_iter()
        .map(|record| {
            (
                record.member_id_hex,
                record.leaf_index,
                record.token_fingerprint,
            )
        })
        .collect::<BTreeSet<_>>();
    let record = |device: &Device| {
        let (member, leaf) = device.leaf(&group);
        let stored = device
            .client
            .app
            .stored_push_registration(&device.label)
            .unwrap()
            .unwrap();
        let expected_fp = notifications::push_token_fingerprint(
            group.as_slice(),
            &member,
            stored.registration.platform,
            &stored.token_bytes,
        )
        .unwrap();
        assert_ne!(expected_fp, stored.registration.token_fingerprint);
        (member, leaf, expected_fp)
    };
    assert_eq!(
        carol_records,
        BTreeSet::from([record(&fx.alice), record(&fx.bob), record(&tablet)])
    );
}
