//! Real account-runtime membership changes through the app projection boundary.

use super::*;
use crate::conversation_presentation::ConversationAuthority;
use cgka_traits::engine::{GroupEvent, SendIntent};

pub(super) fn app_at(dir: &tempfile::TempDir, relay: Arc<ScriptedPushRelayClient>) -> MarmotApp {
    MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_dev_scheduled_convergence_delay_ms(0),
    )
    .with_test_relay_client(relay)
}

/// Deliver actual signed publications through the app's normal inbound seam,
/// and return what they told the host.
pub(super) fn deliver_new<'a>(
    client: &'a mut AppClient,
    relay: &'a ScriptedPushRelayClient,
    cursor: &'a mut usize,
) -> impl std::future::Future<Output = SyncSummary> + 'a {
    crate::client::boxed(move || async move {
        let events = relay.published_events.lock().unwrap().clone();
        let summary = deliver_events(client, &events[*cursor..]).await;
        *cursor = events.len();
        summary
    })
}

/// Deliver `events`, in this order, as `deliver_new` does.
pub(super) async fn deliver_events(
    client: &mut AppClient,
    events: &[NostrTransportEvent],
) -> SyncSummary {
    let mut summary = SyncSummary::default();
    let account = client
        .app
        .account_home()
        .account(&client.state.label)
        .unwrap();
    for event in events {
        let plane = match event.kind {
            1059 if event.tags.iter().any(|tag| {
                tag.first().is_some_and(|v| v == "p") && tag.get(1) == Some(&account.account_id_hex)
            }) =>
            {
                cgka_traits::TransportDeliveryPlane::AccountInbox
            }
            transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE => {
                cgka_traits::TransportDeliveryPlane::Group
            }
            _ => continue,
        };
        summary.merge(
            client
                .ingest_received_delivery(cgka_traits::TransportDelivery {
                    account_id: MemberId::new(hex::decode(&account.account_id_hex).unwrap()),
                    group_id_hint: None,
                    message: event.to_transport_message().unwrap(),
                    received_at: cgka_traits::Timestamp(unix_now_seconds()),
                    source: cgka_traits::TransportDeliverySource {
                        transport: cgka_traits::transport::TransportSource("nostr".into()),
                        plane,
                        endpoint: None,
                        subscription_id: None,
                        wire: None,
                    },
                })
                .await
                .unwrap(),
        );
    }
    summary
}

/// Delay only app projection, retaining every native effect from the owning runtime.
fn collect_effects(
    batch: &mut marmot_session::AccountDeviceEffects,
    mut effects: marmot_session::AccountDeviceEffects,
) {
    macro_rules! append {
        ($($field:ident),+ $(,)?) => {
            $(batch.$field.append(&mut effects.$field);)+
        };
    }
    append!(
        events,
        queued,
        pending_convergence,
        reports,
        fanout,
        failures,
        unresolved_publishes,
        unresolved_app_messages,
        failed_app_messages,
        published_app_messages,
        welcome_failures,
        superseded_intents,
        pending,
    );
    if effects.maintenance_disposition
        == cgka_traits::SendMaintenanceDisposition::PostJoinRotationPendingRetryable
    {
        batch.maintenance_disposition = effects.maintenance_disposition;
    }
}

/// Feed signed relay deliveries to this client's own runtime, delaying app projection.
pub(super) async fn collect_new_deliveries(
    client: &mut AppClient,
    relay: &ScriptedPushRelayClient,
    cursor: &mut usize,
    batch: &mut marmot_session::AccountDeviceEffects,
) {
    let events = relay.published_events.lock().unwrap().clone();
    let account = client
        .app
        .account_home()
        .account(&client.state.label)
        .unwrap();
    for event in &events[*cursor..] {
        let plane = match event.kind {
            1059 if event.tags.iter().any(|tag| {
                tag.first().is_some_and(|v| v == "p") && tag.get(1) == Some(&account.account_id_hex)
            }) =>
            {
                cgka_traits::TransportDeliveryPlane::AccountInbox
            }
            transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE => {
                cgka_traits::TransportDeliveryPlane::Group
            }
            _ => continue,
        };
        let ingested = client
            .runtime
            .ingest_delivery(&cgka_traits::TransportDelivery {
                account_id: MemberId::new(hex::decode(&account.account_id_hex).unwrap()),
                group_id_hint: None,
                message: event.to_transport_message().unwrap(),
                received_at: cgka_traits::Timestamp(unix_now_seconds()),
                source: cgka_traits::TransportDeliverySource {
                    transport: cgka_traits::transport::TransportSource("nostr".into()),
                    plane,
                    endpoint: None,
                    subscription_id: None,
                    wire: None,
                },
            })
            .await
            .unwrap();
        collect_effects(batch, ingested.effects);
    }
    *cursor = events.len();
}

/// Real departure and disband settlement can outpace projection in a single
/// collected batch. Neither history projection nor cleanup may require live MLS.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(feature = "test-policy-overrides")]
async fn real_departure_then_disband_projects_after_mls_deletion() {
    use cgka_traits::engine::GroupStateChange;

    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let bob_account = home.create_account("bob").unwrap();
    let carol_account = home.create_account("carol").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_at(&dir, relay.clone());
    for peer in [&bob_account, &carol_account] {
        remember_test_member_inbox(&app, &peer.account_id_hex, "wss://relay.example");
    }
    let mut bob = app.client("bob").await.unwrap();
    let mut carol = app.client("carol").await.unwrap();
    bob.publish_key_package().await.unwrap();
    carol.publish_key_package().await.unwrap();
    let mut alice = app.client("alice").await.unwrap();
    let group = alice
        .create_group(
            "collected closure",
            &[&bob_account.account_id_hex, &carol_account.account_id_hex],
        )
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let group_hex = hex::encode(group.as_slice());
    let mut alice_cursor = 0;
    let mut bob_cursor = 0;
    let mut carol_cursor = 0;
    deliver_new(&mut bob, &relay, &mut bob_cursor).await;
    deliver_new(&mut carol, &relay, &mut carol_cursor).await;
    bob.sync().await.unwrap();
    carol.sync().await.unwrap();
    bob.accept_group_invite(&group).unwrap();
    carol.accept_group_invite(&group).unwrap();
    assert!(installed_group_routes(&carol, &group) > 0);

    // Share genuine signed token events while both members still belong.
    for label in ["alice", "bob", "carol"] {
        app.set_native_push_enabled(label, true).unwrap();
    }
    let server = nostr::prelude::Keys::generate().public_key().to_hex();
    alice
        .upsert_and_share_push_registration(PushPlatform::Fcm, "alice-token", &server, None)
        .await
        .unwrap();
    bob.upsert_and_share_push_registration(PushPlatform::Fcm, "bob-token", &server, None)
        .await
        .unwrap();
    carol
        .upsert_and_share_push_registration(PushPlatform::Fcm, "carol-token", &server, None)
        .await
        .unwrap();
    deliver_new(&mut carol, &relay, &mut carol_cursor).await;
    carol.sync().await.unwrap();
    let tokens = app.group_push_tokens("carol", &group_hex).unwrap();
    assert!(
        tokens
            .iter()
            .any(|token| token.member_id_hex == bob_account.account_id_hex)
    );
    assert!(
        tokens
            .iter()
            .any(|token| token.member_id_hex != bob_account.account_id_hex)
    );

    bob.leave_group(&group).await.unwrap();
    deliver_new(&mut alice, &relay, &mut alice_cursor).await;
    alice.sync().await.unwrap();
    let delay = alice
        .runtime
        .scheduled_self_remove_auto_commit_delay_ms(&group)
        .unwrap()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(delay + 1)).await;
    alice.retry_group_convergence(&group).await.unwrap();

    let mut batch = marmot_session::AccountDeviceEffects::default();
    collect_new_deliveries(&mut carol, &relay, &mut carol_cursor, &mut batch).await;
    collect_effects(
        &mut batch,
        carol.runtime.advance_convergence(&group).await.unwrap(),
    );
    let bob_member = MemberId::new(hex::decode(&bob_account.account_id_hex).unwrap());
    let departure = batch.events.iter().position(|event| matches!(event,
        GroupEvent::GroupStateChanged { change: GroupStateChange::MemberLeft { member }, .. }
            if member == &bob_member
    )).expect("actual retained departure must be applied before disband");
    assert!(batch.events.iter().any(|event| matches!(event,
        GroupEvent::GroupMemberLeavesRemoved { departed_members, .. }
            if departed_members.contains(&bob_member)
    )));

    alice.disband_group(&group).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            alice.retry_group_convergence(&group).await.unwrap();
            collect_new_deliveries(&mut carol, &relay, &mut carol_cursor, &mut batch).await;
            collect_effects(
                &mut batch,
                carol.runtime.advance_convergence(&group).await.unwrap(),
            );
            if carol
                .runtime
                .group_record(&group)
                .unwrap()
                .disbanded
                .is_some()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("real disband must settle");
    let disband = batch
        .events
        .iter()
        .position(|event| {
            matches!(
                event,
                GroupEvent::GroupStateChanged {
                    change: GroupStateChange::GroupDisbanded,
                    ..
                }
            )
        })
        .expect("actual settlement must emit disband");
    assert!(departure < disband);
    assert!(
        carol
            .runtime
            .session()
            .canonical_group_membership(&group)
            .is_err(),
        "settlement must actually delete live MLS before app projection"
    );

    carol.observe_drained_session_events(&batch).await.unwrap();
    carol.refresh_group_routes().unwrap();
    carol
        .save_state_with_pending_local_group_deletion_frontier_clears()
        .unwrap();
    let assert_projection = |app: &MarmotApp, client: &AppClient| {
        let rows = app
            .timeline_messages_with_query(
                "carol",
                TimelineMessageQuery {
                    group_id_hex: Some(group_hex.clone()),
                    ..Default::default()
                },
            )
            .unwrap()
            .messages;
        assert_eq!(
            rows.iter()
                .filter(|row| row
                    .group_system
                    .as_ref()
                    .is_some_and(|event| event.system_type == "member_left"))
                .count(),
            1
        );
        assert_eq!(
            rows.iter()
                .filter(|row| row
                    .group_system
                    .as_ref()
                    .is_some_and(|event| event.system_type == "group_disbanded"))
                .count(),
            1
        );
        assert!(
            app.group_push_tokens("carol", &group_hex)
                .unwrap()
                .is_empty()
        );
        assert!(
            app.pending_push_registration_removals("carol")
                .unwrap()
                .iter()
                .any(|(group, _)| group == &group_hex)
        );
        assert_eq!(installed_group_routes(client, &group), 0);
        assert!(app.group("carol", &group_hex).unwrap().unwrap().disbanded);
    };
    assert_projection(&app, &carol);
    // Replaying the same genuine batch cannot duplicate history or reinstall routes.
    carol.observe_drained_session_events(&batch).await.unwrap();
    carol.refresh_group_routes().unwrap();
    assert_projection(&app, &carol);
    drop(carol);
    let reopened = app.client("carol").await.unwrap();
    assert_projection(&app, &reopened);
}

/// Document the real runtime's terminal boundary: late competing commits cannot
/// restore a removed copy through normal delivery or convergence retries. The
/// engine's retained-history rollback test is intentionally a lower-level proof.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn late_competing_commit_cannot_restore_terminal_app_copy() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_account = home.create_account("alice").unwrap();
    let bob_account = home.create_account("bob").unwrap();
    let carol_account = home.create_account("carol").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_at(&dir, relay.clone());
    for peer in [&bob_account, &carol_account] {
        remember_test_member_inbox(&app, &peer.account_id_hex, "wss://relay.example");
    }
    let mut bob = app.client("bob").await.unwrap();
    let mut carol = app.client("carol").await.unwrap();
    bob.publish_key_package().await.unwrap();
    carol.publish_key_package().await.unwrap();
    let mut alice = app.client("alice").await.unwrap();
    let group = alice
        .create_group(
            "terminal fork",
            &[&bob_account.account_id_hex, &carol_account.account_id_hex],
        )
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let group_hex = hex::encode(group.as_slice());
    let mut bob_cursor = 0;
    let mut carol_cursor = 0;
    deliver_new(&mut bob, &relay, &mut bob_cursor).await;
    deliver_new(&mut carol, &relay, &mut carol_cursor).await;
    bob.sync().await.unwrap();
    carol.sync().await.unwrap();
    bob.accept_group_invite(&group).unwrap();
    carol.accept_group_invite(&group).unwrap();
    alice
        .promote_admin(&group, &bob_account.account_id_hex)
        .await
        .unwrap();
    deliver_new(&mut bob, &relay, &mut bob_cursor).await;
    deliver_new(&mut carol, &relay, &mut carol_cursor).await;
    bob.retry_group_convergence(&group).await.unwrap();
    carol.retry_group_convergence(&group).await.unwrap();
    assert_eq!(
        alice.runtime.group_record(&group).unwrap().epoch,
        bob.runtime.group_record(&group).unwrap().epoch
    );
    assert_eq!(
        alice.runtime.group_record(&group).unwrap().epoch,
        carol.runtime.group_record(&group).unwrap().epoch
    );

    // Both branches are privileged. The lexicographically smaller admin would
    // win canonical selection if the late rename were admitted to convergence.
    let (mut renamer, mut remover) = if alice_account.account_id_hex < bob_account.account_id_hex {
        (alice, bob)
    } else {
        (bob, alice)
    };
    renamer.send(&group, b"read baseline").await.unwrap();
    deliver_new(&mut carol, &relay, &mut carol_cursor).await;
    carol.sync().await.unwrap();
    app.initialize_chat_read_state("carol", &group_hex).unwrap();
    // Read watermarks use whole seconds; advance past the baseline timestamp.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    renamer
        .send(&group, b"unread before removal")
        .await
        .unwrap();
    deliver_new(&mut carol, &relay, &mut carol_cursor).await;
    carol.sync().await.unwrap();
    let unread = || {
        app.account_unread_summary()
            .unwrap()
            .into_iter()
            .find(|summary| summary.account_id_hex == carol_account.account_id_hex)
            .unwrap()
            .unread_count
    };
    assert!(unread() > 0);
    assert!(can_send(&carol, &group));
    remover
        .remove_members(&group, &[&carol_account.account_id_hex])
        .await
        .unwrap();
    deliver_new(&mut carol, &relay, &mut carol_cursor).await;
    carol.retry_group_convergence(&group).await.unwrap();
    let assert_terminal = |client: &AppClient| {
        assert!(client.runtime.group_record(&group).unwrap().removed);
        assert_eq!(
            app.stored_group_self_membership("carol", &group_hex)
                .unwrap(),
            Some(SelfMembership::Removed)
        );
        assert!(!can_send(client, &group));
        assert_eq!(unread(), 0);
        assert_eq!(installed_group_routes(client, &group), 0);
    };
    assert_terminal(&carol);
    let removed_epoch = carol.runtime.group_record(&group).unwrap().epoch;

    let rename = renamer
        .update_group_profile(&group, Some("late winning rename"), None)
        .await
        .unwrap();
    assert_eq!(
        rename.accept_disposition,
        cgka_traits::SendAcceptDisposition::Published
    );
    assert_eq!(
        renamer.runtime.group_record(&group).unwrap().epoch,
        removed_epoch,
        "the signed rename must compete at the same source epoch as removal"
    );
    assert_eq!(
        app.group(&renamer.state.label, &group_hex)
            .unwrap()
            .unwrap()
            .profile
            .name,
        "late winning rename",
        "the competing author really confirms its branch"
    );
    let mut late = marmot_session::AccountDeviceEffects::default();
    collect_new_deliveries(&mut carol, &relay, &mut carol_cursor, &mut late).await;
    collect_effects(
        &mut late,
        carol.runtime.advance_convergence(&group).await.unwrap(),
    );
    assert!(
        !late
            .events
            .iter()
            .any(|event| matches!(event, GroupEvent::LocalGroupCopyRestored { .. }))
    );
    carol.observe_drained_session_events(&late).await.unwrap();
    carol.retry_group_convergence(&group).await.unwrap();
    assert_terminal(&carol);
    assert_eq!(
        carol.runtime.group_record(&group).unwrap().epoch,
        removed_epoch
    );
    assert_ne!(
        app.chat_list_row("carol", &group_hex)
            .unwrap()
            .unwrap()
            .title,
        "late winning rename"
    );
    drop(carol);
    let reopened = app.client("carol").await.unwrap();
    assert_terminal(&reopened);
}

/// Publish `client`'s KeyPackages and return the one an inviter on the same
/// suites takes, with the real published event the Welcome wrapper needs:
/// the one in the strongest suite `client` supports, `0x0020` on the shipped
/// default (#3973).
pub(super) fn published_key_package<'a>(
    client: &'a mut AppClient,
    relay: &'a ScriptedPushRelayClient,
) -> impl std::future::Future<Output = cgka_traits::KeyPackage> + 'a {
    crate::client::boxed(move || async move {
        let primary = published_primary_key_package(client, relay).await;
        let suite =
            marmot_session::preferred_ciphersuite_ids(&client.runtime.supported_ciphersuite_ids())
                [0];
        if suite == cgka_traits::DEFAULT_CIPHERSUITE_ID {
            return primary;
        }
        let lifecycle = client
            .app
            .account_storage(&client.state.label)
            .unwrap()
            .key_package_lifecycle(suite)
            .unwrap()
            .expect("the post-quantum KeyPackage was published");
        let event_id = lifecycle
            .authored_event_id
            .expect("the post-quantum KeyPackage was published");
        assert!(
            relay
                .published_events
                .lock()
                .unwrap()
                .iter()
                .any(|event| event.kind == 30443
                    && hex::decode(&event.id).unwrap() == event_id.as_slice())
        );
        let mut kp = lifecycle.current_key_package.expect("a current KeyPackage");
        kp.source = Some(cgka_traits::engine::KeyPackageSource { event_id });
        kp
    })
}

/// Publish `client`'s KeyPackages and return its primary (`0x0001`) one,
/// with its real published event.
pub(super) fn published_primary_key_package<'a>(
    client: &'a mut AppClient,
    relay: &'a ScriptedPushRelayClient,
) -> impl std::future::Future<Output = cgka_traits::KeyPackage> + 'a {
    crate::client::boxed(move || async move {
        let mut kp = client.publish_key_package().await.unwrap();
        // The primary's own event: the post-quantum KeyPackage goes out
        // after it, into its own slot.
        let event_id = client
            .key_package_maintenance_status()
            .unwrap()
            .and_then(|lifecycle| lifecycle.authored_event_id)
            .expect("the primary KeyPackage was published");
        assert!(
            relay
                .published_events
                .lock()
                .unwrap()
                .iter()
                .any(|event| event.kind == 30443
                    && hex::decode(&event.id).unwrap() == event_id.as_slice())
        );
        kp.source = Some(cgka_traits::engine::KeyPackageSource { event_id });
        kp
    })
}

/// Read the same stored membership and live authority inputs used by conversation capture.
fn can_send(client: &AppClient, group: &GroupId) -> bool {
    let authority = client.runtime.session().group_authority(group).unwrap();
    let facts = authority.facts;
    ConversationAuthority {
        is_member: facts.is_member,
        self_membership: client
            .app
            .stored_group_self_membership(&client.state.label, &hex::encode(group.as_slice()))
            .unwrap()
            .unwrap(),
        is_admin: facts.is_admin,
        admin_count: facts.admin_count,
        pending_confirmation: false,
        leave_request_pending: client.runtime.session().leave_in_progress(group).unwrap(),
        leave_blocked: false,
        lifecycle: authority.lifecycle.into(),
        unrecoverable: facts.unrecoverable,
        disbanding: authority.disbanding,
        disbanding_enabled: facts.disbanding_enabled,
        has_disbanding_blockers: facts.has_disbanding_blockers,
        admin_leave_steps_down: client.app.admin_leave_steps_down(),
    }
    .capabilities()
    .can_send
}

/// A real sibling SelfRemove must not terminate the surviving device's projection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sibling_selfremove_preserves_surviving_app_device_after_reopen() {
    sibling_selfremove_through_author_command(false).await;
}

/// A group command can confirm a retained sibling departure before its own
/// profile update; the command must observe those native effects as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn own_group_command_observes_retained_sibling_departure() {
    sibling_selfremove_through_author_command(true).await;
}

async fn sibling_selfremove_through_author_command(profile_command: bool) {
    let dir = tempfile::tempdir().unwrap();
    let sibling_dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let bob = home.create_account("bob").unwrap();
    let secret = home
        .load_signing_keys("bob")
        .unwrap()
        .secret_key()
        .to_secret_hex();
    AccountHome::open(sibling_dir.path())
        .import_account("bob", &secret)
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_at(&dir, relay.clone());
    let sibling_app = app_at(&sibling_dir, relay.clone());
    remember_test_member_inbox(&app, &bob.account_id_hex, "wss://relay.example");
    let mut bob_client = app.client("bob").await.unwrap();
    bob_client.publish_key_package().await.unwrap();
    bob_client.sync().await.unwrap();
    let mut alice = app.client("alice").await.unwrap();
    let mut alice_cursor = 0;
    let mut bob_cursor = 0;
    let group = alice
        .create_group("sibling departure", &[&bob.account_id_hex])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    deliver_new(&mut bob_client, &relay, &mut bob_cursor).await;
    bob_client.sync().await.unwrap();
    bob_client.accept_group_invite(&group).unwrap();
    let mut sibling = sibling_app.client("bob").await.unwrap();
    sibling.sync().await.unwrap();
    let mut sibling_cursor = relay.published_events.lock().unwrap().len();
    let kp = published_key_package(&mut sibling, &relay).await;
    let effects = alice
        .runtime
        .send(SendIntent::Invite {
            group_id: group.clone(),
            key_packages: vec![kp],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    alice
        .observe_drained_session_events(&effects)
        .await
        .unwrap();
    deliver_new(&mut sibling, &relay, &mut sibling_cursor).await;
    sibling.sync().await.unwrap();
    sibling.accept_group_invite(&group).unwrap();
    deliver_new(&mut bob_client, &relay, &mut bob_cursor).await;
    bob_client.sync().await.unwrap();
    bob_client.retry_group_convergence(&group).await.unwrap();
    let group_hex = hex::encode(group.as_slice());
    let surviving_leaf = bob_client.runtime.own_leaf_index(&group).unwrap();
    let departing_leaf = sibling.runtime.own_leaf_index(&group).unwrap();
    assert_ne!(surviving_leaf, departing_leaf);
    for leaf in [surviving_leaf, departing_leaf] {
        let mut token = drained_seam_push_token(&group_hex, &bob.account_id_hex, leaf);
        token.token_fingerprint = "same-device-token".into();
        app.upsert_group_push_token("bob", &token).unwrap();
        app.upsert_group_push_token("alice", &token).unwrap();
    }
    relay.fail_publishes_as_unavailable();
    bob_client
        .send(&group, b"retained sibling send")
        .await
        .unwrap();
    let mut fanout = bob_client
        .runtime
        .session()
        .outbound_fanouts_for_group(&group)
        .unwrap()
        .remove(0);
    // Hold the retained send for the whole test. An unavailable target retries
    // a fixed 5 s after its last attempt, which a loaded run can outlast, so
    // date the attempts an hour ahead.
    let held_attempt_ms = u64::try_from(notifications::unix_now_ms()).unwrap() + 60 * 60 * 1_000;
    for index in fanout.outstanding_target_indexes() {
        let failure = fanout.target_failure(index).unwrap().clone();
        for _ in 0..6 {
            fanout
                .mark_attempt_started_at(index, held_attempt_ms)
                .unwrap();
            fanout
                .record_target_failure(index, failure.clone())
                .unwrap();
        }
    }
    bob_client
        .runtime
        .session()
        .put_outbound_fanout(&fanout)
        .unwrap();
    relay.allow_publishes();
    sibling
        .app
        .upsert_push_registration(
            "bob",
            PushPlatform::Fcm,
            "departing-device-token",
            &nostr::prelude::Keys::generate().public_key().to_hex(),
            None,
        )
        .unwrap();
    let peer_token = drained_seam_push_token(
        &group_hex,
        &home.account("alice").unwrap().account_id_hex,
        alice.runtime.own_leaf_index(&group).unwrap(),
    );
    sibling_app
        .upsert_group_push_token("bob", &peer_token)
        .unwrap();
    sibling.leave_group(&group).await.unwrap();
    deliver_new(&mut alice, &relay, &mut alice_cursor).await;
    alice.sync().await.unwrap();
    let delay = alice
        .runtime
        .scheduled_self_remove_auto_commit_delay_ms(&group)
        .unwrap()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(delay + 1)).await;
    if profile_command {
        alice
            .update_group_profile(&group, Some("after departure"), None)
            .await
            .unwrap();
    } else {
        alice.retry_group_convergence(&group).await.unwrap();
    }
    let author_tokens = app.group_push_tokens("alice", &group_hex).unwrap();
    assert_eq!(
        author_tokens.len(),
        1,
        "the public command must observe the author's leaf cleanup"
    );
    assert_eq!(author_tokens[0].leaf_index, surviving_leaf);
    deliver_new(&mut bob_client, &relay, &mut bob_cursor).await;
    bob_client.sync().await.unwrap();
    bob_client.retry_group_convergence(&group).await.unwrap();
    assert_eq!(
        app.stored_group_self_membership("bob", &group_hex).unwrap(),
        Some(SelfMembership::Member)
    );
    assert!(can_send(&bob_client, &group));
    let tokens = app.group_push_tokens("bob", &group_hex).unwrap();
    assert_eq!(tokens.len(), 1);
    assert_eq!(tokens[0].leaf_index, surviving_leaf);
    let assert_held = |app: &MarmotApp| {
        let rows = app
            .timeline_messages_with_query(
                "bob",
                TimelineMessageQuery {
                    group_id_hex: Some(group_hex.clone()),
                    ..Default::default()
                },
            )
            .unwrap()
            .messages;
        let held = rows
            .iter()
            .find(|row| row.plaintext == "retained sibling send")
            .unwrap();
        assert_eq!(held.invalidation_status, None);
        assert!(!rows.iter().any(|row| {
            row.group_system
                .as_ref()
                .is_some_and(|event| event.system_type == "member_left")
        }));
    };
    deliver_new(&mut sibling, &relay, &mut sibling_cursor).await;
    sibling.sync().await.unwrap();
    sibling.retry_group_convergence(&group).await.unwrap();
    assert!(sibling.runtime.group_record(&group).unwrap().removed);
    assert!(!can_send(&sibling, &group));
    assert_eq!(
        sibling
            .app
            .stored_group_self_membership("bob", &group_hex)
            .unwrap(),
        Some(SelfMembership::Left)
    );
    assert!(!sibling.runtime.has_queued_outbound_intents(&group).unwrap());
    assert!(
        sibling
            .app
            .pending_push_registration_removals("bob")
            .unwrap()
            .is_empty(),
        "termination must not enqueue an unsendable removal rumor"
    );
    assert_eq!(
        sibling_app.group_push_tokens("bob", &group_hex).unwrap(),
        vec![peer_token]
    );
    if !profile_command {
        // The durable terminal marker survives an app-projection write failure.
        // Eager open stays usable and retains the repair for its bounded retry.
        drop(sibling);
        let path = sibling_app.account_storage_path("bob");
        let keys = sibling_app.account_home().load_signing_keys("bob").unwrap();
        let key = sibling_app
            .sqlcipher_key("bob", &keys, &path, SqlcipherDatabaseKind::Session)
            .unwrap();
        storage_sqlite::expect_uncounted_writes_for_test(&path);
        let connection = rusqlite::Connection::open(path).unwrap();
        storage_sqlite::open_hardened_sqlcipher(
            &connection,
            &key,
            storage_sqlite::SqlCipherHardening::cipher_only(),
        )
        .unwrap();
        connection.execute_batch("CREATE TRIGGER fail_terminal_repair BEFORE UPDATE OF self_membership ON account_groups
            BEGIN SELECT RAISE(FAIL, 'injected terminal repair failure'); END;").unwrap();
        let mut recovered = sibling_app
            .client("bob")
            .await
            .expect("terminal repair does not abort eager open");
        assert!(recovered.has_pending_runtime_group_subscription_refresh());
        connection
            .execute_batch("DROP TRIGGER fail_terminal_repair")
            .unwrap();
        recovered
            .retry_pending_runtime_group_subscription_refresh()
            .await
            .unwrap();
        assert!(!recovered.has_pending_runtime_group_subscription_refresh());
    }
    assert_held(&app);
    assert!(
        !bob_client
            .runtime
            .session()
            .outbound_fanouts_for_group(&group)
            .unwrap()
            .is_empty()
    );
    let registration = app
        .upsert_push_registration(
            "bob",
            PushPlatform::Fcm,
            "surviving-device-token",
            &nostr::prelude::Keys::generate().public_key().to_hex(),
            None,
        )
        .unwrap();
    assert!(
        app.pending_push_registration_shares(
            "bob",
            &registration.token_fingerprint,
            registration.updated_at_ms
        )
        .unwrap()
        .contains(&group_hex)
    );
    let stale = drained_seam_push_token(&group_hex, &bob.account_id_hex, departing_leaf);
    app.upsert_group_push_token("bob", &stale).unwrap();
    assert_eq!(app.group_push_tokens("bob", &group_hex).unwrap().len(), 2);
    drop(bob_client);
    drop(alice);
    drop(app);
    let reopened = app_at(&dir, relay.clone());
    let path = reopened.account_storage_path("bob");
    let keys = reopened.account_home().load_signing_keys("bob").unwrap();
    let key = reopened
        .sqlcipher_key("bob", &keys, &path, SqlcipherDatabaseKind::Session)
        .unwrap();
    storage_sqlite::expect_uncounted_writes_for_test(&path);
    let connection = rusqlite::Connection::open(path).unwrap();
    storage_sqlite::open_hardened_sqlcipher(
        &connection,
        &key,
        storage_sqlite::SqlCipherHardening::cipher_only(),
    )
    .unwrap();
    connection
        .execute_batch(&format!(
            "CREATE TRIGGER fail_reopen_leaf_cleanup BEFORE DELETE ON group_push_tokens
        WHEN OLD.leaf_index = {departing_leaf}
        BEGIN SELECT RAISE(FAIL, 'injected leaf cleanup failure'); END;"
        ))
        .unwrap();
    let mut client = if profile_command {
        let plane = MarmotRelayPlane::new(None, relay);
        let mut client = reopened
            .local_client_with_relay_plane_and_hydration("bob", &plane, None, true, None)
            .await
            .unwrap();
        crate::runtime::account_worker::drain_deferred_hydration(&mut client)
            .await
            .unwrap();
        client
    } else {
        reopened.client("bob").await.unwrap()
    };
    assert_eq!(
        reopened.group_push_tokens("bob", &group_hex).unwrap().len(),
        2
    );
    assert!(client.has_pending_runtime_group_subscription_refresh());
    connection
        .execute_batch("DROP TRIGGER fail_reopen_leaf_cleanup")
        .unwrap();
    client
        .retry_pending_runtime_group_subscription_refresh()
        .await
        .unwrap();
    assert!(client.pending_push_leaf_reconciliations.is_empty());
    assert!(can_send(&client, &group));
    assert!(
        !client
            .runtime
            .session()
            .outbound_fanouts_for_group(&group)
            .unwrap()
            .is_empty()
    );
    assert!(
        reopened
            .pending_push_registration_shares(
                "bob",
                &registration.token_fingerprint,
                registration.updated_at_ms
            )
            .unwrap()
            .contains(&group_hex)
    );
    let repaired = reopened.group_push_tokens("bob", &group_hex).unwrap();
    assert_eq!(repaired.len(), 1, "hydration repairs missed leaf cleanup");
    assert_eq!(repaired[0].leaf_index, surviving_leaf);
    assert_held(&reopened);
}

/// Projection contract only: native restoration re-enables the existing unread
/// aggregate without inserting an invitation or changing the read watermark.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_restoration_restores_projection_unread_without_invitation() {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = app_at(&dir, Arc::new(ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("unread contract", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let group_hex = hex::encode(group.as_slice());
    app.initialize_chat_read_state("alice", &group_hex).unwrap();
    // An explicit projection fixture; authenticity/reorg reachability belongs
    // to separate engine and real-runtime tests, not this synthetic event seam.
    app.record_account_app_event(
        "alice",
        &AppMessageProjection {
            authority: None,
            message_id_hex: "unread-projection-fixture".into(),
            source_message_id_hex: None,
            direction: "received".into(),
            group_id_hex: group_hex.clone(),
            sender: nostr::prelude::Keys::generate().public_key().to_hex(),
            plaintext: "already retained unread".into(),
            kind: MARMOT_APP_EVENT_KIND_CHAT,
            tags: Vec::new(),
            source_epoch: Some(1),
            retention: None,
            recorded_at: Some(unix_now_seconds() + 60),
            origin_commit_id: None,
            moderation_grant: false,
        },
    )
    .unwrap();
    let unread = || {
        app.account_unread_summary()
            .unwrap()
            .into_iter()
            .find(|summary| summary.account_id_hex == account.account_id_hex)
            .unwrap()
            .unread_count
    };
    assert_eq!(unread(), 1);
    let termination = marmot_session::AccountDeviceEffects {
        events: vec![GroupEvent::LocalGroupCopyTerminated {
            group_id: group.clone(),
            voluntary: false,
        }],
        ..Default::default()
    };
    client
        .observe_drained_session_events(&termination)
        .await
        .unwrap();
    assert_eq!(unread(), 0);
    let restoration = marmot_session::AccountDeviceEffects {
        events: vec![GroupEvent::LocalGroupCopyRestored { group_id: group }],
        ..Default::default()
    };
    client
        .observe_drained_session_events(&restoration)
        .await
        .unwrap();
    assert_eq!(unread(), 1);
    client
        .observe_drained_session_events(&restoration)
        .await
        .unwrap();
    assert_eq!(unread(), 1);
    let rows = app
        .timeline_messages_with_query(
            "alice",
            TimelineMessageQuery {
                group_id_hex: Some(group_hex),
                ..Default::default()
            },
        )
        .unwrap()
        .messages;
    assert_eq!(rows.len(), 1);
    assert!(rows[0].group_system.is_none());
    drop(client);
    let _reopened = app.client("alice").await.unwrap();
    assert_eq!(unread(), 1);
}

/// Explicit projection-seam regression: a termination consumed after the engine
/// already restored its tree must still withdraw purged sends. This is not a
/// scheduler-driven rollback test; the engine retained-history test owns that proof.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn termination_then_restoration_preserves_failed_sends_and_archive() {
    #[derive(Clone, Copy)]
    enum Observer {
        Drained,
        Retry,
        Command,
        Maintenance,
    }
    for (archived, seam, failed) in [
        (false, Observer::Drained, false),
        (true, Observer::Drained, false),
        (false, Observer::Retry, false),
        (true, Observer::Retry, false),
        (false, Observer::Command, false),
        (true, Observer::Command, false),
        (false, Observer::Maintenance, false),
        (true, Observer::Maintenance, false),
        (true, Observer::Drained, true),
        (true, Observer::Retry, true),
        (true, Observer::Command, true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        let account = home.create_account("alice").unwrap();
        let app = app_at(&dir, Arc::new(ScriptedPushRelayClient::default()));
        let mut client = app.client("alice").await.unwrap();
        let group = client
            .create_group("effect batch", &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let group_hex = hex::encode(group.as_slice());
        client.set_group_archived(&group, archived).unwrap();
        let peer = nostr::prelude::Keys::generate().public_key().to_hex();
        let peer_token = drained_seam_push_token(&group_hex, &peer, 7);
        app.upsert_group_push_token("alice", &peer_token).unwrap();
        let storage = app.account_storage("alice").unwrap().app_storage();
        let mut withdrawn = peer_token.clone();
        withdrawn.leaf_index = 8;
        storage
            .apply_group_push_token_tombstone(&storage_sqlite::AccountGroupPushTokenTombstone {
                group_id_hex: group_hex.clone(),
                member_id_hex: peer.clone(),
                leaf_index: 8,
                platform: withdrawn.platform.platform_byte(),
                server_pubkey_hex: withdrawn.server_pubkey_hex.clone(),
                owner_ts: withdrawn.owner_ts + 1,
                record_digest: "peer-withdrawal".to_owned(),
                removal_proof: None,
                created_at_ms: 500,
            })
            .unwrap();

        app.record_account_app_event(
            "alice",
            &AppMessageProjection {
                authority: None,
                message_id_hex: "held".into(),
                source_message_id_hex: None,
                direction: "sent".into(),
                group_id_hex: group_hex.clone(),
                sender: account.account_id_hex.clone(),
                plaintext: "held send".into(),
                kind: MARMOT_APP_EVENT_KIND_CHAT,
                tags: Vec::new(),
                source_epoch: Some(1),
                retention: None,
                recorded_at: Some(11),
                origin_commit_id: None,
                moderation_grant: false,
            },
        )
        .unwrap();
        let mut effects = marmot_session::AccountDeviceEffects {
            events: vec![
                GroupEvent::LocalGroupCopyTerminated {
                    group_id: group.clone(),
                    voluntary: false,
                },
                GroupEvent::LocalGroupCopyRestored {
                    group_id: group.clone(),
                },
            ],
            ..Default::default()
        };
        if failed {
            effects.failures.push(marmot_session::PublishFailure {
                oversized: None,
                no_usable_relay: false,
                message_id: MessageId::new(vec![0xef; 32]),
                reason: "unrelated publication failed".into(),
            });
        }
        let result = match seam {
            Observer::Drained => client
                .observe_drained_session_events(&effects)
                .await
                .map(|_| ()),
            Observer::Retry => client
                .observe_convergence_retry_effects(&group, &effects)
                .await
                .map(|_| ()),
            Observer::Command => {
                client
                    .observe_recovery_evidence_then_fail_if_publish_failed(&effects)
                    .await
            }
            Observer::Maintenance => client
                .finish_maintenance_effects(&effects)
                .await
                .map(|_| ()),
        };
        assert_eq!(result.is_err(), failed);
        assert_eq!(
            app.group_push_tokens("alice", &group_hex).unwrap(),
            vec![peer_token]
        );
        assert!(
            !storage
                .apply_group_push_token(&account_group_push_token_from_app(&withdrawn))
                .unwrap(),
            "termination/restoration must preserve peers' anti-resurrection evidence"
        );

        assert_eq!(
            app.stored_group_self_membership("alice", &group_hex)
                .unwrap(),
            Some(SelfMembership::Member)
        );
        assert_eq!(
            app.group("alice", &group_hex).unwrap().unwrap().archived,
            archived
        );
        let row = app
            .timeline_messages_with_query(
                "alice",
                TimelineMessageQuery {
                    group_id_hex: Some(group_hex.clone()),
                    ..Default::default()
                },
            )
            .unwrap()
            .messages
            .into_iter()
            .find(|row| row.message_id_hex == "held")
            .unwrap();
        assert_eq!(
            row.invalidation_status.as_deref(),
            Some("local_publish_failed")
        );
        // Replay stays absolute and must not create any kind-1210 invitation.
        // The unrelated publication is not retried by this native-event replay.
        effects.failures.clear();
        client
            .observe_drained_session_events(&effects)
            .await
            .unwrap();
        assert!(
            app.timeline_messages_with_query(
                "alice",
                TimelineMessageQuery {
                    group_id_hex: Some(group_hex),
                    ..Default::default()
                }
            )
            .unwrap()
            .messages
            .iter()
            .all(|row| row.group_system.is_none())
        );
    }
}

/// The maintenance boundary observes each native recovery transition once,
/// even though summary construction and membership projection are separate.
#[cfg(feature = "product-analytics-export")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn maintenance_counts_one_recovery_transition() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let mut app = app_at(&dir, Arc::new(ScriptedPushRelayClient::default()));
    app.inner_mut().product_analytics = marmot_observability::test_product_collector();
    let runtime = app.runtime();
    runtime.set_usage_diagnostics_consent(true).unwrap();
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("maintenance observation", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let effects = marmot_session::AccountDeviceEffects {
        events: vec![GroupEvent::PendingCommitRecovered {
            group_id: group,
            recovered_epoch: cgka_traits::EpochId(1),
        }],
        ..Default::default()
    };
    client.finish_maintenance_effects(&effects).await.unwrap();
    let payloads = app.inner.product_analytics.test_payloads();
    let transitions: Vec<_> = payloads
        .iter()
        .filter(|event| {
            event["eventName"] == "mdk_recovery_summary"
                && event["props"]["operation"] == "pending_commit"
        })
        .collect();
    assert_eq!(transitions.len(), 1);
    assert_eq!(transitions[0]["props"]["count_bucket"], "1");
}

/// A storage failure after the first native event retains the whole drained
/// batch. Retrying projects the tail without changing the primary publish result.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn partial_native_projection_retries_without_republishing() {
    for (seam, failed_publish) in [
        (0, false),
        (0, true),
        (1, false),
        (1, true),
        (2, false),
        (2, true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let account = AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let app = app_at(&dir, relay.clone());
        let mut client = app.client("alice").await.unwrap();
        client.prepare_transport().await.unwrap();
        let group = client
            .create_group("projection retry", &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let group_hex = hex::encode(group.as_slice());
        client.take_pending_applied_sync_summary();
        app.record_account_app_event(
            "alice",
            &AppMessageProjection {
                authority: None,
                message_id_hex: "held-prefix".into(),
                source_message_id_hex: None,
                direction: "sent".into(),
                group_id_hex: group_hex.clone(),
                sender: account.account_id_hex.clone(),
                plaintext: "pending before storage fault".into(),
                kind: MARMOT_APP_EVENT_KIND_CHAT,
                tags: Vec::new(),
                source_epoch: Some(1),
                retention: None,
                recorded_at: Some(11),
                origin_commit_id: None,
                moderation_grant: false,
            },
        )
        .unwrap();

        let path = app.account_storage_path("alice");
        let keys = app.account_home().load_signing_keys("alice").unwrap();
        let key = app
            .sqlcipher_key("alice", &keys, &path, SqlcipherDatabaseKind::Session)
            .unwrap();
        storage_sqlite::expect_uncounted_writes_for_test(&path);
        let connection = rusqlite::Connection::open(path).unwrap();
        storage_sqlite::open_hardened_sqlcipher(
            &connection,
            &key,
            storage_sqlite::SqlCipherHardening::cipher_only(),
        )
        .unwrap();
        connection
            .execute_batch(
                "CREATE TRIGGER fail_restoration BEFORE UPDATE OF self_membership ON account_groups
             WHEN OLD.self_membership = 'removed' AND NEW.self_membership = 'member'
             BEGIN SELECT RAISE(FAIL, 'injected restoration failure'); END;",
            )
            .unwrap();
        let mut effects = marmot_session::AccountDeviceEffects {
            events: vec![
                GroupEvent::LocalGroupCopyTerminated {
                    group_id: group.clone(),
                    voluntary: false,
                },
                GroupEvent::LocalGroupCopyRestored {
                    group_id: group.clone(),
                },
                GroupEvent::GroupStateChanged {
                    group_id: group.clone(),
                    epoch: cgka_traits::EpochId(1),
                    actor: Some(MemberId::new(hex::decode(&account.account_id_hex).unwrap())),
                    change: cgka_traits::GroupStateChange::GroupRenamed {
                        name: "committed tail".into(),
                        previous_name: None,
                    },
                    origin_commit_id: Some(MessageId::new(vec![0xe3; 32])),
                },
            ],
            ..Default::default()
        };
        // Canonical app payloads model already authenticated native deliveries.
        // Push protocol traffic must stay hidden even when the next event fails.
        let message_events = [MARMOT_APP_EVENT_KIND_CHAT, 447, 448, 449]
            .into_iter()
            .map(|kind| GroupEvent::MessageReceived {
                authority: None,
                group_id: group.clone(),
                message_id: MessageId::new(vec![kind as u8; 32]),
                sender: MemberId::new(hex::decode(&account.account_id_hex).unwrap()),
                sender_leaf_index: None,
                epoch: client.runtime.group_record(&group).unwrap().epoch,
                payload: cgka_traits::app_event::MarmotAppEvent::new(
                    &account.account_id_hex,
                    12,
                    kind,
                    Vec::new(),
                    "projection prefix",
                )
                .encode()
                .unwrap(),
                retention: None,
                encrypted_media_secret: None,
            })
            .collect::<Vec<_>>();
        effects.events.splice(0..0, message_events);
        if failed_publish {
            effects.failures.push(marmot_session::PublishFailure {
                oversized: None,
                no_usable_relay: false,
                message_id: MessageId::new(vec![0xe4; 32]),
                reason: "primary failure".into(),
            });
        }
        let publications = relay.published_events.lock().unwrap().len();
        let result = match seam {
            0 => {
                client
                    .observe_recovery_evidence_then_fail_if_publish_failed(&effects)
                    .await
            }
            1 => client
                .observe_drained_session_events(&effects)
                .await
                .map(|_| ()),
            _ => client
                .observe_convergence_retry_effects(&group, &effects)
                .await
                .map(|_| ()),
        };
        if failed_publish {
            assert!(
                matches!(result, Err(AppError::Publish(reason)) if reason == "primary failure")
            );
        } else if seam == 0 {
            result.unwrap();
        } else {
            assert!(
                result.is_err(),
                "ordinary observers still report their storage failure"
            );
        }
        assert_eq!(
            app.stored_group_self_membership("alice", &group_hex)
                .unwrap(),
            Some(SelfMembership::Removed)
        );
        assert!(client.has_pending_runtime_group_subscription_refresh());
        assert_eq!(client.pending_applied_effects.len(), 1);
        let native_only = seam == 0 && !failed_publish;
        let prefix = client.take_pending_applied_sync_summary();
        assert!(
            prefix
                .messages
                .iter()
                .all(|message| !notifications::is_push_gossip_kind(message.kind))
        );
        assert!(
            prefix.messages.is_empty(),
            "outbox notifications wait for the failed batch's acknowledgement checkpoint"
        );
        let cleanup_count = |summary: &crate::SyncSummary| {
            summary
                .projection_updates
                .iter()
                .flat_map(|update| &update.timeline_messages)
                .filter(|row| {
                    row.message_id_hex == "held-prefix"
                        && row.invalidation_status.as_deref() == Some("local_publish_failed")
                })
                .count()
        };
        assert_eq!(
            cleanup_count(&prefix),
            usize::from(native_only),
            "native-only prefixes are immediately visible; outbox batches wait for acknowledgement"
        );
        assert!(
            client
                .retry_pending_runtime_group_subscription_refresh()
                .await
                .is_err()
        );
        assert_eq!(client.pending_applied_effects.len(), 1);
        assert!(
            client
                .take_pending_applied_sync_summary()
                .messages
                .iter()
                .all(|message| !notifications::is_push_gossip_kind(message.kind))
        );
        connection
            .execute_batch("DROP TRIGGER fail_restoration")
            .unwrap();
        client
            .retry_pending_runtime_group_subscription_refresh()
            .await
            .unwrap();
        assert_eq!(
            app.stored_group_self_membership("alice", &group_hex)
                .unwrap(),
            Some(SelfMembership::Member)
        );
        assert!(!client.has_pending_runtime_group_subscription_refresh());
        assert!(client.pending_applied_effects.is_empty());
        let summary = client.take_pending_applied_sync_summary();
        assert!(
            summary
                .messages
                .iter()
                .all(|message| !notifications::is_push_gossip_kind(message.kind))
        );
        assert_eq!(
            summary
                .messages
                .iter()
                .filter(|message| message.kind == MARMOT_APP_EVENT_KIND_CHAT)
                .count(),
            usize::from(!native_only),
            "repair emits the deferred chat once when the seam observes messages"
        );
        assert_eq!(
            cleanup_count(&prefix) + cleanup_count(&summary),
            1,
            "the committed invalidation survives the failed tail and is delivered once"
        );
        if failed_publish {
            assert_eq!(
                summary
                    .projection_updates
                    .iter()
                    .flat_map(|u| &u.timeline_messages)
                    .filter(|row| row.group_system.is_some())
                    .count(),
                1
            );
        }
        assert_eq!(
            relay.published_events.lock().unwrap().len(),
            publications,
            "projection retry must not republish"
        );
        client
            .retry_pending_runtime_group_subscription_refresh()
            .await
            .unwrap();
        assert!(
            client
                .take_pending_applied_sync_summary()
                .projection_updates
                .is_empty()
        );
    }
}

/// Failure in the row-synthesis tail must retain the earlier successful write
/// and retry the remaining row with its original observation timestamp.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn committed_activity_tail_retries_after_storage_failure() {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_at(&dir, relay.clone());
    let mut client = app.client("alice").await.unwrap();
    client.prepare_transport().await.unwrap();
    let group = client
        .create_group("row retry", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    client.take_pending_applied_sync_summary();
    let path = app.account_storage_path("alice");
    let keys = app.account_home().load_signing_keys("alice").unwrap();
    let key = app
        .sqlcipher_key("alice", &keys, &path, SqlcipherDatabaseKind::Session)
        .unwrap();
    storage_sqlite::expect_uncounted_writes_for_test(&path);
    let connection = rusqlite::Connection::open(path).unwrap();
    storage_sqlite::open_hardened_sqlcipher(
        &connection,
        &key,
        storage_sqlite::SqlCipherHardening::cipher_only(),
    )
    .unwrap();
    connection
        .execute_batch(
            "CREATE TRIGGER fail_activity_tail BEFORE INSERT ON app_events
         WHEN NEW.kind = 1210 AND (SELECT COUNT(*) FROM app_events WHERE kind = 1210) > 0
         BEGIN SELECT RAISE(FAIL, 'injected activity tail failure'); END;",
        )
        .unwrap();
    let effects = marmot_session::AccountDeviceEffects {
        events: (2..=3)
            .map(|epoch| GroupEvent::GroupStateChanged {
                group_id: group.clone(),
                epoch: cgka_traits::EpochId(epoch),
                actor: Some(MemberId::new(hex::decode(&account.account_id_hex).unwrap())),
                change: cgka_traits::GroupStateChange::GroupRenamed {
                    name: format!("rename {epoch}"),
                    previous_name: None,
                },
                origin_commit_id: Some(MessageId::new(vec![epoch as u8; 32])),
            })
            .collect(),
        ..Default::default()
    };
    let publications = relay.published_events.lock().unwrap().len();
    client
        .observe_send_applied_effects(&effects)
        .await
        .expect_err("the injected activity tail is retained for retry");
    assert!(client.has_pending_runtime_group_subscription_refresh());
    assert_eq!(client.pending_applied_effects.len(), 1);
    let count = || {
        connection
            .query_row(
                "SELECT COUNT(*) FROM app_events WHERE kind = 1210",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
    };
    assert_eq!(count(), 1, "first row committed before failure");
    connection
        .execute_batch("DROP TRIGGER fail_activity_tail")
        .unwrap();
    client
        .retry_pending_runtime_group_subscription_refresh()
        .await
        .unwrap();
    assert_eq!(count(), 2);
    assert!(client.pending_applied_effects.is_empty());
    let summary = client.take_pending_applied_sync_summary();
    let ids = summary
        .projection_updates
        .iter()
        .flat_map(|u| &u.timeline_messages)
        .filter(|row| row.group_system.is_some())
        .map(|row| &row.message_id_hex)
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(ids.len(), 2, "subscribers receive both committed rows");
    assert_eq!(relay.published_events.lock().unwrap().len(), publications);
    client.observe_send_applied_effects(&effects).await.unwrap();
    assert!(
        !client.has_pending_runtime_group_subscription_refresh(),
        "successful ordinary activity must not arm an unnecessary route rebuild"
    );
}

/// Independent hydration repairs must not serialize unrelated groups behind a
/// persistent storage fault or prevent the account's route refresh from finishing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_push_sweep_does_not_block_other_groups_or_routes() {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = app_at(&dir, Arc::new(ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();
    client.prepare_transport().await.unwrap();
    let first = client
        .create_group("first repair", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let second = client
        .create_group("second repair", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    for group in [&first, &second] {
        app.upsert_group_push_token(
            "alice",
            &drained_seam_push_token(&hex::encode(group.as_slice()), &account.account_id_hex, 777),
        )
        .unwrap();
        client
            .pending_push_leaf_reconciliations
            .insert(group.clone());
    }
    // Fail the first iteration deterministically, independently of HashSet order.
    let blocked = client
        .pending_push_leaf_reconciliations
        .iter()
        .next()
        .unwrap()
        .clone();
    let healthy = if blocked == first { second } else { first };
    let blocked_hex = hex::encode(blocked.as_slice());
    let healthy_hex = hex::encode(healthy.as_slice());
    let path = app.account_storage_path("alice");
    let keys = app.account_home().load_signing_keys("alice").unwrap();
    let key = app
        .sqlcipher_key("alice", &keys, &path, SqlcipherDatabaseKind::Session)
        .unwrap();
    storage_sqlite::expect_uncounted_writes_for_test(&path);
    let connection = rusqlite::Connection::open(path).unwrap();
    storage_sqlite::open_hardened_sqlcipher(
        &connection,
        &key,
        storage_sqlite::SqlCipherHardening::cipher_only(),
    )
    .unwrap();
    connection
        .execute_batch(&format!(
            "CREATE TRIGGER fail_one_leaf_sweep BEFORE DELETE ON group_push_tokens
        WHEN OLD.group_id_hex = '{blocked_hex}'
        BEGIN SELECT RAISE(FAIL, 'injected group-specific cleanup failure'); END;"
        ))
        .unwrap();
    assert!(
        client
            .retry_pending_runtime_group_subscription_refresh()
            .await
            .is_err()
    );
    assert_eq!(
        app.group_push_tokens("alice", &blocked_hex).unwrap().len(),
        1
    );
    assert!(
        app.group_push_tokens("alice", &healthy_hex)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        client.pending_push_leaf_reconciliations,
        HashSet::from([blocked])
    );
    assert!(
        !client.pending_runtime_group_subscription_refresh,
        "the independent route refresh must finish despite the token cleanup error"
    );
    assert!(client.has_pending_runtime_group_subscription_refresh());
    connection
        .execute_batch("DROP TRIGGER fail_one_leaf_sweep")
        .unwrap();
    assert!(
        !client
            .retry_pending_runtime_group_subscription_refresh()
            .await
            .unwrap()
    );
    assert!(
        app.group_push_tokens("alice", &blocked_hex)
            .unwrap()
            .is_empty()
    );
}

/// A blocked one-shot activity row survives the managed worker's live receive
/// boundary and is delivered without another engine event or client reopen.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(feature = "test-policy-overrides")]
async fn managed_worker_keeps_activity_retry_while_live_delivery_waits() {
    assert_managed_worker_retains_activity(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn managed_worker_keeps_activity_after_late_checkpoint_failure() {
    assert_managed_worker_retains_activity(true).await;
}

async fn assert_managed_worker_retains_activity(late_checkpoint: bool) {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_account = home.create_account("alice").unwrap();
    let bob_account = home.create_account("bob").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_at(&dir, relay.clone());
    remember_test_member_inbox(&app, &alice_account.account_id_hex, "wss://relay.example");
    remember_test_member_inbox(&app, &bob_account.account_id_hex, "wss://relay.example");
    let mut alice = app.client("alice").await.unwrap();
    alice.publish_key_package().await.unwrap();
    let mut bob = app.client("bob").await.unwrap();
    let group = bob
        .create_group("worker retry", &[&alice_account.account_id_hex])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let mut cursor = 0;
    deliver_new(&mut alice, &relay, &mut cursor).await;
    alice.sync().await.unwrap();
    alice.accept_group_invite(&group).unwrap();
    let path = app.account_storage_path("alice");
    let keys = home.load_signing_keys("alice").unwrap();
    let key = app
        .sqlcipher_key("alice", &keys, &path, crate::SqlcipherDatabaseKind::Session)
        .unwrap();
    storage_sqlite::expect_uncounted_writes_for_test(&path);
    let connection = rusqlite::Connection::open(path).unwrap();
    storage_sqlite::open_hardened_sqlcipher(
        &connection,
        &key,
        storage_sqlite::SqlCipherHardening::cipher_only(),
    )
    .unwrap();
    drop(alice);
    let runtime = app.runtime();
    let mut notifications = runtime.subscribe();
    let mut timeline = runtime
        .subscribe_timeline_messages(
            "alice",
            TimelineMessageQuery {
                group_id_hex: Some(hex::encode(group.as_slice())),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    runtime
        .retry_group_convergence("alice", &group)
        .await
        .unwrap();
    let maintenance_snapshot = || {
        runtime
            .app_performance_snapshot()
            .runtime_operations
            .into_iter()
            .find(|snapshot| {
                snapshot.operation == crate::RuntimePerformanceOperation::WorkerMaintenanceDue
            })
            .expect("every runtime operation is exported")
    };
    // Each worker runs an initial startup maintenance pass. Wait for it to
    // finish before installing the fault, so it cannot complete during the
    // bounded-retry window below and look like a maintenance-driven recovery
    // (mdk#3351).
    tokio::time::timeout(Duration::from_secs(30), async {
        while {
            let snapshot = maintenance_snapshot();
            snapshot.completed == 0 || snapshot.in_flight > 0
        } {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("worker must finish its startup maintenance pass");
    let baseline = timeline.take_snapshot().messages.len();
    let fault = if late_checkpoint {
        "CREATE TRIGGER fail_live_activity BEFORE INSERT ON account_groups WHEN NEW.profile_name = 'surviving worker rename' BEGIN SELECT RAISE(FAIL, 'injected late checkpoint'); END;"
    } else {
        "CREATE TRIGGER fail_live_activity BEFORE INSERT ON app_events WHEN NEW.kind = 1210 BEGIN SELECT RAISE(FAIL, 'injected live activity'); END;"
    };
    connection.execute_batch(fault).unwrap();
    let cursor = relay.published_events.lock().unwrap().len();
    bob.update_group_profile(&group, Some("surviving worker rename"), None)
        .await
        .unwrap();
    let signed = relay.published_events.lock().unwrap()[cursor..]
        .iter()
        .find(|event| event.kind == transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE)
        .unwrap()
        .clone();
    let delivery = cgka_traits::TransportDelivery {
        account_id: MemberId::new(hex::decode(&alice_account.account_id_hex).unwrap()),
        group_id_hint: Some(group.clone()),
        message: signed.to_transport_message().unwrap(),
        received_at: cgka_traits::Timestamp(unix_now_seconds()),
        source: cgka_traits::TransportDeliverySource {
            transport: cgka_traits::transport::TransportSource("nostr".into()),
            plane: cgka_traits::TransportDeliveryPlane::Group,
            endpoint: None,
            subscription_id: None,
            wire: None,
        },
    };
    app.inner
        .relay_plane
        .route_account_delivery_for_test(delivery.clone());
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let crate::MarmotAppEvent::AccountError(error) = notifications.recv().await.unwrap()
                && error.account_label == "alice"
            {
                break;
            }
        }
    })
    .await
    .expect("worker must reach the injected projection failure");
    // Another live delivery used to provoke reopening the client, losing its
    // one-shot retry. Keep the fault through several bounded retry turns.
    let cursor = relay.published_events.lock().unwrap().len();
    bob.send(&group, b"chat waiting behind activity")
        .await
        .unwrap();
    let next_signed = relay.published_events.lock().unwrap()[cursor..]
        .iter()
        .find(|event| event.kind == transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE)
        .unwrap()
        .clone();
    let mut later_delivery = delivery;
    later_delivery.message = next_signed.to_transport_message().unwrap();
    app.inner
        .relay_plane
        .route_account_delivery_for_test(later_delivery);
    tokio::time::sleep(Duration::from_millis(300)).await;
    // A maintenance pass also reaches the activity, by replaying the
    // delivery; count it so a delivery that waited for one fails.
    let ticks = || maintenance_snapshot().completed;
    let ticks_before = ticks();
    connection
        .execute_batch("DROP TRIGGER fail_live_activity")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            timeline.recv().await.unwrap();
            let page = timeline.take_snapshot();
            if page.messages.iter().any(|message| {
                message.kind == 1210 && message.plaintext.contains("surviving worker rename")
            }) && page
                .messages
                .iter()
                .any(|message| message.plaintext == "chat waiting behind activity")
            {
                break;
            }
        }
    })
    .await
    .expect("quiet worker retry must deliver the one-shot activity");
    assert_eq!(
        ticks(),
        ticks_before,
        "the bounded projection retry delivers it, not the next maintenance pass"
    );
    assert_eq!(timeline.take_snapshot().messages.len(), baseline + 2);
    runtime.shutdown().await;
}

/// mdk#2628 3.5a: a Welcome the runtime publishes outside the invite call
/// reaches the host like one the call sent. Convergence commits an invite that
/// a settlement window held back, the Welcome it then publishes fails, and the
/// failure leaves a pending record and one host event. The same Welcome
/// failing again, as a later pass may report it, is not announced twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn welcome_failed_after_convergence_reaches_the_host_once() {
    use super::push_token_reshare::Device;
    const QUIESCENCE_MS: u64 = 2_000;
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(QUIESCENCE_MS)
            .with_dev_scheduled_convergence_delay_ms(0),
    )
    .with_test_relay_client(relay.clone());
    let mut alice = Device::create(&home, &app, "alice").await;
    let mut bob = Device::create(&home, &app, "bob").await;
    let carol = Device::create(&home, &app, "carol").await;
    let group = alice
        .client
        .create_group("released welcome", &[&bob.account_id_hex])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    bob.join(&relay, &group).await;
    // Bob's Commit opens a settlement window on Alice, which holds her invite
    // back for convergence to commit.
    bob.client
        .runtime
        .send(SendIntent::SelfUpdate {
            group_id: group.clone(),
        })
        .await
        .unwrap();
    alice.receive(&relay).await;
    alice
        .client
        .invite_members(&group, &[carol.account_id_hex.as_str()])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    assert!(
        alice
            .client
            .runtime
            .has_queued_outbound_intents(&group)
            .unwrap()
    );

    relay.fail_publishes_of_kind(transport_nostr_peeler::KIND_NIP59_GIFT_WRAP);
    tokio::time::sleep(Duration::from_millis(QUIESCENCE_MS + 200)).await;
    alice.client.retry_group_convergence(&group).await.unwrap();
    assert!(
        !alice
            .client
            .runtime
            .has_queued_outbound_intents(&group)
            .unwrap(),
        "convergence committed the invite"
    );
    let events = alice.client.take_pending_welcome_delivery_events();
    let [pending] = events.as_slice() else {
        panic!("one host event for the failed Welcome, got {events:?}");
    };
    assert_eq!(pending.group_id_hex, hex::encode(group.as_slice()));
    assert_eq!(pending.recipient_hex, carol.account_id_hex);
    let recorded = app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .list_pending_welcome_deliveries()
        .unwrap();
    assert_eq!(
        recorded
            .iter()
            .map(|record| record.message_id_hex.as_str())
            .collect::<Vec<_>>(),
        [pending.message_id_hex.as_str()],
        "the failure is recorded before any reconcile"
    );

    let again = marmot_session::AccountDeviceEffects {
        welcome_failures: vec![marmot_session::WelcomeDeliveryFailure {
            size_class: None,
            message_id: cgka_traits::MessageId::new(hex::decode(&pending.message_id_hex).unwrap()),
            recipient: MemberId::new(hex::decode(&carol.account_id_hex).unwrap()),
            group_id: Some(group.clone()),
            reason: "relay refused".to_owned(),
        }],
        ..Default::default()
    };
    alice
        .client
        .finish_maintenance_effects(&again)
        .await
        .unwrap();
    assert!(
        alice
            .client
            .take_pending_welcome_delivery_events()
            .is_empty(),
        "a repeated failure is not announced again"
    );
}

/// mdk#2628 3.5a: the engine stages an invite's Welcomes with its commit, so
/// the invite writes no pending Welcome delivery before exposing the commit.
/// It goes through while that table refuses writes, the invitee joins, and a
/// delivered Welcome leaves no pending row.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_needs_no_pending_welcome_row() {
    use super::push_token_reshare::Device;
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(relay.clone());
    let mut alice = Device::create(&home, &app, "alice").await;
    let mut bob = Device::create(&home, &app, "bob").await;
    let mut carol = Device::create(&home, &app, "carol").await;
    let group = alice
        .client
        .create_group("no pending row", &[&bob.account_id_hex])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    bob.join(&relay, &group).await;

    let connection = alice.raw_connection();
    connection
        .execute_batch(
            "CREATE TRIGGER no_pending_welcome BEFORE INSERT ON app_pending_welcome_delivery
             BEGIN SELECT RAISE(FAIL, 'injected pending Welcome write'); END;",
        )
        .unwrap();
    alice
        .client
        .invite_members(&group, &[carol.account_id_hex.as_str()])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    connection
        .execute_batch("DROP TRIGGER no_pending_welcome")
        .unwrap();

    carol.join(&relay, &group).await;
    assert!(
        alice
            .client
            .pending_welcome_deliveries()
            .unwrap()
            .is_empty()
    );
}

#[cfg(feature = "test-policy-overrides")]
#[path = "canonical_membership/admin_sign_out.rs"]
mod admin_sign_out;
#[cfg(feature = "test-policy-overrides")]
#[path = "canonical_membership/rival_branch_leave.rs"]
mod rival_branch_leave;
