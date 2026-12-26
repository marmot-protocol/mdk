#[path = "nostr_stack/chaos.rs"]
mod chaos;
use crate::support;

use cgka_engine::canonicalization::CanonicalizationPolicy;
use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent};
use cgka_traits::engine::{CreateGroupRequest, GroupEvent, KeyPackage, SendIntent};
use cgka_traits::ingest::{IngestOutcome, InputRejectionCategory};
use cgka_traits::{EpochId, GroupId, MessageId, TransportEndpoint, TransportPublishReport};
use marmot_session::{IngestEffects, PublishWork};
use support::nostr_stack::{CreatedGroup, NostrStackHarness, StackClient};

#[tokio::test]
async fn nostr_adapter_peeler_and_session_deliver_welcome_and_group_message() {
    let stack = NostrStackHarness::new();
    let mut alice = stack.client("alice").await;
    let mut bob = stack.client("bob").await;

    let created = create_group_for_bob(&mut alice, &mut bob).await;
    let welcome_report = publish_confirm_and_deliver_welcome(
        &stack,
        &mut alice,
        &mut bob,
        created.pending,
        created.welcome,
    )
    .await;

    assert!(welcome_report.met_required_acks());
    stack.sync_group(&bob, &created.group_id).await;

    publish_app_message(
        &stack,
        &mut alice,
        &created.group_id,
        b"hello through the nostr stack",
    )
    .await;

    let received = stack
        .deliver_next_to_group_session(&mut bob)
        .await
        .expect("group delivery should reach bob");
    assert_received(
        &received,
        &alice,
        created.group_id,
        b"hello through the nostr stack",
    );
}

#[tokio::test]
async fn welcome_publish_reports_partial_relay_acceptance_below_quorum() {
    let stack = NostrStackHarness::new();
    let mut alice = stack.client("alice").await;
    let mut bob = stack.client("bob").await;
    let created = create_group_for_bob(&mut alice, &mut bob).await;

    stack.accept_only_next_publish(1);
    let report = stack
        .publish_welcome_to_endpoints(
            &alice,
            &bob,
            created.welcome,
            vec![bob.inbox_endpoint.clone(), backup_inbox("bob")],
            2,
        )
        .await
        .unwrap();

    assert_eq!(report.accepted_count(), 1);
    assert_eq!(report.failed.len(), 1);
    assert!(!report.met_required_acks());
}

#[tokio::test]
async fn group_delivery_requires_synced_group_subscription() {
    let stack = NostrStackHarness::new();
    let mut alice = stack.client("alice").await;
    let mut bob = stack.client("bob").await;
    let created = create_group_for_bob(&mut alice, &mut bob).await;
    publish_confirm_and_deliver_welcome(
        &stack,
        &mut alice,
        &mut bob,
        created.pending,
        created.welcome,
    )
    .await;

    publish_app_message(&stack, &mut alice, &created.group_id, b"sync gated").await;
    let published = stack.take_one_published();

    let before_sync = stack
        .deliver_event_to_session(
            &mut bob,
            stack.group_endpoint(),
            "before-sync",
            published.event.clone(),
        )
        .await;
    assert!(before_sync.is_none());

    stack.sync_group(&bob, &created.group_id).await;
    let after_sync = stack
        .deliver_event_to_session(
            &mut bob,
            stack.group_endpoint(),
            "after-sync",
            published.event,
        )
        .await
        .expect("synced group delivery should reach bob");
    assert_received(&after_sync, &alice, created.group_id, b"sync gated");
}

#[tokio::test]
async fn duplicate_group_relay_delivery_is_idempotent_at_session_boundary() {
    let stack = NostrStackHarness::new();
    let mut alice = stack.client("alice").await;
    let mut bob = stack.client("bob").await;
    let created = create_group_for_bob(&mut alice, &mut bob).await;
    publish_confirm_and_deliver_welcome(
        &stack,
        &mut alice,
        &mut bob,
        created.pending,
        created.welcome,
    )
    .await;
    stack.sync_group(&bob, &created.group_id).await;
    settle_immediately(&mut bob);

    publish_app_message(&stack, &mut alice, &created.group_id, b"dedupe me").await;
    let published = stack.take_one_published();

    let first = stack
        .deliver_event_to_session(
            &mut bob,
            stack.group_endpoint(),
            "first-delivery",
            published.event.clone(),
        )
        .await
        .expect("first delivery should reach bob");
    assert_eq!(first.outcome, IngestOutcome::Processed);

    let repeated = stack
        .deliver_event_to_session(
            &mut bob,
            stack.group_endpoint(),
            "second-delivery",
            published.event.clone(),
        )
        .await;
    assert!(repeated.is_none(), "live, bob gets the message once");

    let duplicate = stack
        .recover_event_to_session(&mut bob, published.event)
        .await
        .expect("recovery hands bob a second copy");
    assert!(matches!(
        duplicate.outcome,
        IngestOutcome::Ignored {
            category: InputRejectionCategory::Duplicate
        }
    ));
    assert!(duplicate.effects.events.is_empty());
}

#[tokio::test]
async fn invite_group_evolution_publishes_commit_and_welcome_through_stack() {
    let stack = NostrStackHarness::new();
    let mut alice = stack.client("alice").await;
    let mut bob = stack.client("bob").await;
    let mut carol = stack.client("carol").await;
    let created = create_group_for_bob(&mut alice, &mut bob).await;
    publish_confirm_and_deliver_welcome(
        &stack,
        &mut alice,
        &mut bob,
        created.pending,
        created.welcome,
    )
    .await;
    stack.sync_group(&bob, &created.group_id).await;

    let welcome_report = invite_carol(&stack, &mut alice, &mut carol, &created.group_id).await;
    assert_eq!(alice.session.epoch(&created.group_id).unwrap(), EpochId(2));

    let commit_event = stack.take_next_published();
    assert_eq!(commit_event.endpoints, vec![stack.group_endpoint()]);
    let bob_commit = stack
        .deliver_event_to_session(
            &mut bob,
            stack.group_endpoint(),
            "bob-commit",
            commit_event.event,
        )
        .await
        .expect("commit delivery should reach bob");
    assert!(matches!(bob_commit.outcome, IngestOutcome::Buffered { .. }));
    settle_immediately(&mut bob);
    bob.session
        .advance_convergence(&created.group_id)
        .await
        .unwrap();
    assert_eq!(bob.session.epoch(&created.group_id).unwrap(), EpochId(2));

    let welcome_event = stack.take_next_published();
    assert_eq!(welcome_event.endpoints, vec![carol.inbox_endpoint.clone()]);
    let carol_endpoint = carol.inbox_endpoint.clone();
    let carol_joined = stack
        .deliver_event_to_session(
            &mut carol,
            carol_endpoint,
            "carol-welcome",
            welcome_event.event,
        )
        .await
        .expect("welcome delivery should reach carol");
    assert_eq!(
        carol_joined.effects.events,
        vec![GroupEvent::GroupJoined {
            explicitly_confirmed: false,
            group_id: created.group_id.clone(),
            via_welcome: welcome_report.message_id,
            welcomer: Some(alice.account_id.clone()),
            forwarded: Default::default(),
        }]
    );
    assert_eq!(carol.session.epoch(&created.group_id).unwrap(), EpochId(2));
}

async fn invite_carol(
    stack: &NostrStackHarness,
    alice: &mut StackClient,
    carol: &mut StackClient,
    group_id: &GroupId,
) -> TransportPublishReport {
    let carol_key_package =
        key_package_with_event_id(carol.session.fresh_key_package().await.unwrap(), 0xC0);
    let invite = alice
        .session
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![carol_key_package],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (pending, commit, welcome) = match &invite.publish[0] {
        PublishWork::GroupEvolution {
            msg,
            welcomes,
            pending,
        } => (
            *pending,
            msg.clone(),
            support::nostr_stack::seal_and_bind(&mut alice.session, welcomes)
                .await
                .remove(0),
        ),
        other => panic!("expected group evolution publish work, got {other:?}"),
    };

    let commit_report = stack
        .publish_group(alice, group_id, commit, 1)
        .await
        .unwrap();
    let welcome_report = stack
        .publish_welcome(alice, carol, welcome, 1)
        .await
        .unwrap();
    assert!(commit_report.met_required_acks());
    assert!(welcome_report.met_required_acks());
    alice.session.confirm_published(pending).await.unwrap();
    welcome_report
}

async fn create_group_for_bob(alice: &mut StackClient, bob: &mut StackClient) -> CreatedGroup {
    create_stack_group(
        alice,
        bob,
        0xB0,
        "nostr-stack".into(),
        "session adapter peeler integration",
    )
    .await
}

async fn create_stack_group(
    alice: &mut StackClient,
    bob: &mut StackClient,
    marker: u8,
    name: String,
    description: &str,
) -> CreatedGroup {
    let bob_key_package =
        key_package_with_event_id(bob.session.fresh_key_package().await.unwrap(), marker);
    let routing = support::nostr_stack::nostr_routing_component(name.as_bytes());
    let created = alice
        .session
        .create_group(CreateGroupRequest {
            name,
            description: description.into(),
            members: vec![bob_key_package],
            required_features: vec![],
            app_components: vec![routing],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    CreatedGroup::from_effects(&mut alice.session, created).await
}

fn key_package_with_event_id(key_package: KeyPackage, marker: u8) -> KeyPackage {
    KeyPackage::with_source_event_id(
        key_package.bytes().to_vec(),
        MessageId::new(vec![marker; 32]),
    )
}

fn assert_received(
    received: &IngestEffects,
    alice: &StackClient,
    group_id: GroupId,
    payload: &[u8],
) {
    assert_eq!(received.outcome, IngestOutcome::Processed);
    let [GroupEvent::MessageReceived { message_id, .. }] = received.effects.events.as_slice()
    else {
        panic!("expected exactly one received-message event");
    };
    assert_eq!(message_id.as_slice().len(), 32);
    assert_eq!(
        received.effects.events,
        vec![GroupEvent::MessageReceived {
            authority: None,
            group_id,
            message_id: message_id.clone(),
            epoch: EpochId(1),
            sender: alice.session.self_id(),
            sender_leaf_index: Some(0),
            payload: app_payload_for(alice, payload),
            retention: Some(cgka_traits::AppMessageRetentionDecision::new(
                1_700_000_000,
                0,
            )),
            encrypted_media_secret: None,
        }]
    );
}

async fn publish_app_message(
    stack: &NostrStackHarness,
    sender: &mut StackClient,
    group: &GroupId,
    payload: &[u8],
) {
    let message = send_app_message(sender, group, payload).await;
    let report = stack
        .publish_group(sender, group, message, 1)
        .await
        .unwrap();
    assert!(report.met_required_acks());
}

async fn send_app_message(
    sender: &mut StackClient,
    group_id: &cgka_traits::GroupId,
    payload: &[u8],
) -> cgka_traits::TransportMessage {
    let sent = sender
        .session
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(sender, payload),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap();
    match &sent.publish[0] {
        PublishWork::ApplicationMessage { msg, .. } => msg.clone(),
        other => panic!("expected application message publish work, got {other:?}"),
    }
}

fn app_payload_for(sender: &StackClient, payload: impl AsRef<[u8]>) -> Vec<u8> {
    let content = String::from_utf8(payload.as_ref().to_vec()).expect("test app payload is utf8");
    MarmotAppEvent::new(
        hex::encode(sender.session.self_id().as_slice()),
        1_700_000_000,
        MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        content,
    )
    .encode()
    .expect("test app event encodes")
}

async fn publish_confirm_and_deliver_welcome(
    stack: &NostrStackHarness,
    alice: &mut StackClient,
    bob: &mut StackClient,
    pending: cgka_traits::PendingStateRef,
    welcome: cgka_traits::TransportMessage,
) -> TransportPublishReport {
    let welcome_report = stack.publish_welcome(alice, bob, welcome, 1).await.unwrap();
    assert!(welcome_report.met_required_acks());
    let confirmed = alice.session.confirm_published(pending).await.unwrap();
    assert_eq!(confirmed.events.len(), 1);

    let joined = stack
        .deliver_next_to_inbox_session(bob)
        .await
        .expect("welcome delivery should reach bob");
    assert_eq!(
        joined.effects.events,
        vec![GroupEvent::GroupJoined {
            explicitly_confirmed: false,
            group_id: match &confirmed.events[0] {
                GroupEvent::GroupCreated { group_id } => group_id.clone(),
                other => panic!("expected GroupCreated event, got {other:?}"),
            },
            via_welcome: welcome_report.message_id.clone(),
            welcomer: Some(alice.account_id.clone()),
            forwarded: Default::default(),
        }]
    );
    welcome_report
}

fn settle_immediately(bob: &mut StackClient) {
    bob.session
        .set_convergence_policy(CanonicalizationPolicy {
            settlement_quiescence_ms: 0,
            ..CanonicalizationPolicy::default()
        })
        .expect("convergence policy accepted");
}

fn backup_inbox(label: &str) -> TransportEndpoint {
    TransportEndpoint(format!("wss://{label}-backup.example"))
}
