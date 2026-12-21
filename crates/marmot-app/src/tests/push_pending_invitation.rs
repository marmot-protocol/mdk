//! An unanswered invitation releases none of this device's push state to the
//! group it names (mdk#4672). A shared token can wake the device even after
//! it leaves, so nothing goes out before the user accepts: no registration,
//! no announce, no repair list. Each case watches what the invited device
//! sends and what another member of the group ends up holding, and keeps an
//! accepted chat beside the invitation to show that it goes on sharing.

use super::push_announce::{end_join_windows, finish_post_join_fetch};
use super::push_token_reshare::Device;
use super::*;
use cgka_traits::engine::SendIntent;
use std::time::Duration;

const RELAY: &str = "wss://relay.example";

/// The shipped policy: a post-quantum group takes push v2 only (#4236).
fn default_policy() -> MarmotAppConfig {
    MarmotAppConfig::white_noise()
        .with_dev_settlement_quiescence_ms(0)
        .with_dev_scheduled_convergence_delay_ms(0)
}

/// Classical groups, where push v1 and v2 coexist.
fn coexistence() -> MarmotAppConfig {
    default_policy().with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID])
}

/// Bob accepted `control` from Alice and has not answered `invited`, where
/// Carol is a member too.
struct Fixture {
    _dir: tempfile::TempDir,
    relay: Arc<ScriptedPushRelayClient>,
    server: ::nostr::prelude::Keys,
    control: GroupId,
    invited: GroupId,
    alice: Device,
    bob: Device,
    carol: Device,
}

impl Fixture {
    async fn new(config: MarmotAppConfig) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let app = MarmotApp::with_relay_and_config(dir.path(), RELAY, config)
            .with_test_relay_client(relay.clone());
        let server = ::nostr::prelude::Keys::generate();
        let mut alice = Device::create(&home, &app, "alice").await;
        let mut bob = Device::create(&home, &app, "bob").await;
        let mut carol = Device::create(&home, &app, "carol").await;

        let control = found(&mut alice, "control", &[&bob]).await;
        bob.join(&relay, &control).await;
        finish_post_join_fetch(&bob, &control);
        establish_leaf(&mut bob, &control).await;
        for device in [&mut alice, &mut bob, &mut carol] {
            let token = format!("{}-token", device.label);
            register(device, &token, &server).await;
        }

        let invited = found(&mut alice, "invited", &[&bob, &carol]).await;
        carol.join(&relay, &invited).await;
        establish_leaf(&mut carol, &invited).await;
        // Bob's device joins on the Welcome and keeps its leaf up to date,
        // whether or not Bob has answered.
        bob.receive(&relay).await;
        bob.client
            .drive_ratchet_tree_fetches_for_test()
            .await
            .unwrap();
        assert!(is_pending(&bob, &invited));
        establish_leaf(&mut bob, &invited).await;

        let mut fx = Self {
            _dir: dir,
            relay,
            server,
            control,
            invited,
            alice,
            bob,
            carol,
        };
        // Alice's registration reaches Bob, who could relay it.
        fx.alice.receive(&fx.relay).await;
        settle(&mut fx.alice).await;
        push_turn(&mut fx.alice).await;
        fx
    }

    /// Bob processes everything published and sends all the push gossip he
    /// owes; then Alice processes what he sent. Returns how many messages his
    /// push work put on the wire in `invited`.
    async fn bob_turn(&mut self) -> usize {
        self.bob.receive(&self.relay).await;
        settle(&mut self.bob).await;
        let before = self.wire_messages(&self.invited);
        push_turn(&mut self.bob).await;
        let sent = self.wire_messages(&self.invited) - before;
        self.alice.receive(&self.relay).await;
        sent
    }

    /// Group messages published to `group`'s route.
    fn wire_messages(&self, group: &GroupId) -> usize {
        let route = self
            .alice
            .client
            .state
            .groups
            .get(group)
            .unwrap()
            .nostr_routing
            .nostr_group_id_hex
            .clone();
        self.relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| {
                event.kind == transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE
                    && event.tags.iter().any(|tag| tag.get(1) == Some(&route))
            })
            .count()
    }

    /// Bob's turn puts nothing in `invited`, Alice holds nothing of his
    /// there, and the worker has no push work left to poll for.
    async fn assert_bob_stays_silent(&mut self, step: &str) {
        let sent = self.bob_turn().await;
        assert_eq!(
            gossip_kinds(&self.bob, &self.invited),
            Vec::<u64>::new(),
            "{step}: push gossip left the invited device"
        );
        assert_eq!(sent, 0, "{step}: push work published to the invited group");
        assert_eq!(
            tokens_held(&self.alice, &self.invited, &self.bob),
            Vec::<String>::new(),
            "{step}: another member holds the invited device's token"
        );
        assert!(
            !self.bob.client.has_pending_push_registration_work(),
            "{step}: the held share keeps the push retry running"
        );
    }

    /// Every way push state could reach the group while Bob has not answered.
    async fn leave_the_invitation_unanswered(mut self) -> Self {
        self.assert_bob_stays_silent("the Welcome arrived").await;
        let shared = tokens_held(&self.alice, &self.control, &self.bob);
        assert!(!shared.is_empty(), "the accepted chat has Bob's token");

        self.bob = self.bob.reopen().await;
        self.assert_bob_stays_silent("the app restarted").await;

        register(&mut self.bob, "bob-refreshed-token", &self.server).await;
        self.assert_bob_stays_silent("the token was refreshed")
            .await;
        assert!(
            self.bob
                .client
                .app
                .push_registration(&self.bob.label)
                .unwrap()
                .unwrap()
                .last_shared_at_ms
                .is_some(),
            "every accepted chat has the registration, so it counts as shared"
        );
        let refreshed = tokens_held(&self.alice, &self.control, &self.bob);
        assert_eq!(refreshed.len(), shared.len());
        assert!(
            refreshed.iter().all(|token| !shared.contains(token)),
            "the accepted chat has the refreshed token"
        );

        self.alice
            .client
            .send(&self.invited, b"are you there?")
            .await
            .unwrap();
        self.assert_bob_stays_silent("missed messages arrived")
            .await;

        finish_post_join_fetch(&self.bob, &self.invited);
        end_join_windows(&mut self.bob);
        self.assert_bob_stays_silent("the join window ended").await;
        assert!(
            !self.bob.client.push_timing_owed(),
            "the held announce and repair asks keep the push job polling"
        );

        // Carol holds no records, so every member that holds some owes her a
        // list. Bob holds Alice's.
        assert!(!tokens_held(&self.bob, &self.invited, &self.alice).is_empty());
        finish_post_join_fetch(&self.carol, &self.invited);
        settle(&mut self.carol).await;
        end_join_windows(&mut self.carol);
        push_turn(&mut self.carol).await;
        assert!(!gossip_kinds(&self.carol, &self.invited).is_empty());
        self.assert_bob_stays_silent("another member asked for repair")
            .await;
        self.assert_bob_stays_silent("the worker retried").await;
        self
    }
}

async fn found(founder: &mut Device, name: &str, invitees: &[&Device]) -> GroupId {
    let invitees = invitees
        .iter()
        .map(|device| device.account_id_hex.as_str())
        .collect::<Vec<_>>();
    founder
        .client
        .create_group(name, &invitees)
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members")
}

/// The self-update a joined device makes, which gives its leaf the instance
/// id a v2 record needs.
async fn establish_leaf(device: &mut Device, group: &GroupId) {
    let effects = device
        .client
        .runtime
        .send(SendIntent::SelfUpdate {
            group_id: group.clone(),
        })
        .await
        .unwrap();
    device
        .client
        .observe_drained_session_events(&effects)
        .await
        .unwrap();
}

async fn register(device: &mut Device, token: &str, server: &::nostr::prelude::Keys) {
    let (_, kem) = super::push_v2::derive_test_xwing_keypair(0x46);
    device
        .client
        .app
        .set_native_push_enabled(&device.label, true)
        .unwrap();
    device
        .client
        .upsert_and_share_push_registration_v2(
            PushPlatform::Fcm,
            token,
            &server.public_key().to_hex(),
            Some(&kem),
            Some(RELAY.to_owned()),
        )
        .await
        .unwrap();
}

/// The device's catch-up has run, and it answers a repair ask at once.
async fn settle(device: &mut Device) {
    device.can_fetch().await;
    device.client.push_announce_timing.repair_slot = Duration::ZERO;
    device.client.push_announce_timing.repair_jitter_max = Duration::ZERO;
}

/// The push work the account worker runs.
async fn push_turn(device: &mut Device) {
    device
        .client
        .retry_pending_push_registration_shares_best_effort()
        .await;
}

fn is_pending(device: &Device, group: &GroupId) -> bool {
    device
        .client
        .state
        .groups
        .get(group)
        .unwrap()
        .pending_confirmation
}

/// Kinds of the push gossip `device` sent to `group` since it opened.
fn gossip_kinds(device: &Device, group: &GroupId) -> Vec<u64> {
    device
        .client
        .test_sent_push_gossip
        .iter()
        .filter(|(sent_to, _)| sent_to == group)
        .map(|(_, event)| event.kind)
        .collect()
}

/// Fingerprints of the tokens of `owner` that `holder` holds in `group`, in
/// either push version.
fn tokens_held(holder: &Device, group: &GroupId, owner: &Device) -> Vec<String> {
    let app = &holder.client.app;
    let group_hex = hex::encode(group.as_slice());
    let v1 = app
        .group_push_tokens(&holder.label, &group_hex)
        .unwrap()
        .into_iter()
        .map(|token| (token.member_id_hex, token.token_fingerprint));
    let v2 = app
        .active_group_push_tokens_v2(&holder.label, &group_hex)
        .unwrap()
        .into_iter()
        .map(|token| (token.record.member_id_hex, token.record.token_fingerprint));
    v1.chain(v2)
        .filter(|(member, _)| *member == owner.account_id_hex)
        .map(|(_, fingerprint)| fingerprint)
        .collect()
}

/// Once Bob accepts, his current registration and the announce his join owed
/// go out as in any other chat.
async fn accepting_shares_the_current_registration(config: MarmotAppConfig) {
    let mut fx = Fixture::new(config)
        .await
        .leave_the_invitation_unanswered()
        .await;
    let _ = fx.bob.client.take_queued_push_registration_share();
    fx.bob.client.accept_group_invite(&fx.invited).unwrap();
    assert!(fx.bob.client.has_pending_push_registration_work());
    assert!(
        fx.bob.client.take_queued_push_registration_share(),
        "accepting arms the worker's retry, so an offline accept still shares"
    );
    assert!(fx.bob_turn().await > 0);

    let held = tokens_held(&fx.alice, &fx.invited, &fx.bob);
    let expected = notifications::push_token_fingerprint(
        fx.invited.as_slice(),
        &fx.bob.account_id_hex,
        PushPlatform::Fcm,
        b"bob-refreshed-token",
    )
    .unwrap();
    assert!(!held.is_empty());
    assert!(held.iter().all(|fingerprint| *fingerprint == expected));
    fx.bob_turn().await;
    assert!(!fx.bob.client.has_pending_push_registration_work());
    assert!(!fx.bob.client.has_due_push_announce());
}

/// Declining publishes the departure and nothing about push, then or after a
/// restart.
async fn declining_discloses_nothing(config: MarmotAppConfig) {
    let mut fx = Fixture::new(config).await;
    fx.assert_bob_stays_silent("the Welcome arrived").await;
    let before = fx.wire_messages(&fx.invited);
    fx.bob
        .client
        .decline_group_invite(&fx.invited)
        .await
        .unwrap();
    assert_eq!(gossip_kinds(&fx.bob, &fx.invited), Vec::<u64>::new());
    assert_eq!(
        fx.wire_messages(&fx.invited) - before,
        1,
        "the departure alone is published"
    );
    fx.assert_bob_stays_silent("the invitation was declined")
        .await;
    fx.bob = fx.bob.reopen().await;
    fx.assert_bob_stays_silent("the app restarted after the decline")
        .await;
    register(&mut fx.bob, "bob-latest-token", &fx.server).await;
    fx.assert_bob_stays_silent("the token was refreshed after the decline")
        .await;
    assert!(
        fx.alice
            .client
            .runtime
            .scheduled_self_remove_auto_commit_delay_ms(&fx.invited)
            .unwrap()
            .is_some(),
        "Alice received the departure and will commit it"
    );
}

/// While Bob's device cannot tell whether it ever shared a token with the
/// group, a decline publishes neither a withdrawal nor the departure. It
/// works once the lookup does.
async fn declining_waits_for_a_failed_token_lookup() {
    let mut fx = Fixture::new(coexistence()).await;
    fx.bob_turn().await;
    let before = fx.wire_messages(&fx.invited);
    let storage = fx.bob.client.app.account_storage(&fx.bob.label).unwrap();
    storage
        .execute_batch_for_test("ALTER TABLE group_push_tokens RENAME TO held_aside")
        .unwrap();
    let refused = fx.bob.client.decline_group_invite(&fx.invited).await;
    assert!(
        matches!(refused, Err(AppError::Transport(_))),
        "the withdrawal is still owed"
    );
    assert_eq!(gossip_kinds(&fx.bob, &fx.invited), Vec::<u64>::new());
    assert_eq!(fx.wire_messages(&fx.invited), before);
    assert!(is_pending(&fx.bob, &fx.invited));
    assert!(fx.bob.client.has_pending_push_registration_work());

    storage
        .execute_batch_for_test("ALTER TABLE held_aside RENAME TO group_push_tokens")
        .unwrap();
    fx.bob
        .client
        .decline_group_invite(&fx.invited)
        .await
        .unwrap();
    assert_eq!(gossip_kinds(&fx.bob, &fx.invited), Vec::<u64>::new());
    assert_eq!(fx.wire_messages(&fx.invited), before + 1);
    assert!(!fx.bob.client.has_pending_push_registration_work());
}

/// A version before mdk#4672 could share a token before the user answered.
/// Declining then withdraws it, as leaving any other chat does. The live
/// group decides, not the saved row, which a re-invite updates later.
async fn declining_withdraws_a_token_shared_before_the_hold() {
    let mut fx = Fixture::new(default_policy()).await;
    fx.bob.client.accept_group_invite(&fx.invited).unwrap();
    fx.bob_turn().await;
    assert_eq!(tokens_held(&fx.alice, &fx.invited, &fx.bob).len(), 1);
    fx.bob
        .client
        .state
        .groups
        .get_mut(&fx.invited)
        .unwrap()
        .pending_confirmation = true;
    let sent = gossip_kinds(&fx.bob, &fx.invited);
    register(&mut fx.bob, "bob-refreshed-token", &fx.server).await;
    fx.bob_turn().await;
    assert_eq!(gossip_kinds(&fx.bob, &fx.invited), sent);

    fx.bob
        .client
        .decline_group_invite(&fx.invited)
        .await
        .unwrap();
    assert_eq!(
        gossip_kinds(&fx.bob, &fx.invited)[sent.len()..],
        [notifications::MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL]
    );
    fx.alice.receive(&fx.relay).await;
    assert!(tokens_held(&fx.alice, &fx.invited, &fx.bob).is_empty());
}

#[test]
fn accepting_shares_the_current_registration_under_the_default_policy() {
    run_composed_app_runtime_test("pending-invite-accept-default", || {
        accepting_shares_the_current_registration(default_policy())
    });
}

#[test]
fn accepting_shares_the_current_registration_under_coexistence() {
    run_composed_app_runtime_test("pending-invite-accept-coexistence", || {
        accepting_shares_the_current_registration(coexistence())
    });
}

#[test]
fn declining_discloses_nothing_under_the_default_policy() {
    run_composed_app_runtime_test("pending-invite-decline-default", || {
        declining_discloses_nothing(default_policy())
    });
}

#[test]
fn declining_discloses_nothing_under_coexistence() {
    run_composed_app_runtime_test("pending-invite-decline-coexistence", || {
        declining_discloses_nothing(coexistence())
    });
}

#[test]
fn declining_withdraws_a_token_an_earlier_version_shared() {
    run_composed_app_runtime_test(
        "pending-invite-decline-withdraws",
        declining_withdraws_a_token_shared_before_the_hold,
    );
}

#[test]
fn declining_waits_until_the_token_lookup_works() {
    run_composed_app_runtime_test(
        "pending-invite-decline-lookup",
        declining_waits_for_a_failed_token_lookup,
    );
}
