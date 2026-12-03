//! Engine behavior under **production transport visibility**.
//!
//! Every other Tier-2 file installs the pass-through `MockPeeler`, so each test
//! client can read every message regardless of which epoch state produced it.
//! Real transports do not work that way: a group message is sealed under the
//! sender's current-epoch exporter secret and carries no epoch hint, so a
//! device that never entered that epoch state sees opaque bytes.
//!
//! These tests install [`EpochSealedPeeler`] instead and assert the engine
//! behaviors that only this visibility model can exercise — starting with the
//! same-epoch fork, where post-fork traffic on a branch a device has not
//! adopted is unreadable until the convergence pass materializes that branch.

// Tests read stored records directly (see the crate clippy.toml).
#![allow(clippy::disallowed_methods)]

use cgka_engine::feature_registry::FeatureRegistry;
use cgka_engine::{Engine, EngineBuilder};
use cgka_traits::engine::{CgkaEngine, CreateGroupRequest, SendIntent, SendResult};
use cgka_traits::error::PeelerError;
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::ingest::IngestOutcome;
use cgka_traits::message::{MessageState, StoredMessagePayload};
use cgka_traits::storage::{GroupStorage, MessageStorage};
use cgka_traits::transport::{Timestamp, TransportEnvelope, TransportMessage};
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};
use std::collections::HashMap;
use storage_sqlite::SqliteAccountStorage;

use crate::support;
use support::epoch_sealed_peeler::{
    EpochSealedPeeler, GROUP_EVENT_EXPORTER_KEY, seal_group_payload, unseal_group_payload,
};
use support::proof_signer;
use support::raw_inbox::{join_raw, seal_and_bind};

fn pad32(name: &[u8]) -> Vec<u8> {
    // Marmot credential identities MUST be a valid 32-byte x-only secp256k1
    // public key (spec/foundation/identity.md). Derive one deterministically
    // from the ergonomic label so member tracking stays stable across a run.
    use k256::schnorr::SigningKey;
    use sha2::{Digest, Sha256};
    let mut counter = 0u64;
    loop {
        let mut material = [0u8; 32];
        let mut hasher = Sha256::new();
        hasher.update(b"cgka-engine-test-identity-v1");
        hasher.update(name);
        hasher.update(counter.to_be_bytes());
        material.copy_from_slice(&hasher.finalize());
        if let Ok(sk) = SigningKey::from_slice(&material) {
            return sk.verifying_key().to_bytes().to_vec();
        }
        counter += 1;
    }
}

fn build_client(id: &[u8]) -> Engine<SqliteAccountStorage> {
    build_client_with_storage(id).0
}

fn build_client_with_storage(id: &[u8]) -> (Engine<SqliteAccountStorage>, SqliteAccountStorage) {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let engine = EngineBuilder::new(storage.clone())
        .legacy_compatibility_profile()
        .identity(pad32(id))
        .account_identity_proof_signer(proof_signer(id))
        .feature_registry(FeatureRegistry::new())
        .peeler(Box::new(EpochSealedPeeler))
        .build()
        .unwrap();
    (engine, storage)
}

fn route(msg: TransportMessage, group_id: &GroupId) -> TransportMessage {
    TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..msg
    }
}

fn test_context(epoch: u64, secret: &[u8; 32]) -> GroupContextSnapshot {
    let mut secrets = HashMap::new();
    secrets.insert(GROUP_EVENT_EXPORTER_KEY.to_string(), secret.to_vec());
    GroupContextSnapshot::new(EpochId(epoch), secrets, Some(vec![7; 32]))
}

#[test]
fn sealed_payload_round_trips_under_the_sealing_context() {
    let ctx = test_context(4, &[0xAB; 32]);

    let sealed = seal_group_payload(b"inner mls bytes", &ctx).unwrap();

    assert_ne!(
        sealed, b"inner mls bytes",
        "a sealed payload must not carry the plaintext on the wire"
    );
    assert_eq!(
        unseal_group_payload(&sealed, &ctx).unwrap(),
        b"inner mls bytes"
    );
}

#[test]
fn sealed_payload_is_opaque_to_a_context_that_holds_a_different_epoch_secret() {
    let sender = test_context(4, &[0xAB; 32]);
    // Same epoch NUMBER, different epoch STATE: exactly the rival-branch shape.
    let rival_branch_at_same_epoch = test_context(4, &[0xCD; 32]);

    let sealed = seal_group_payload(b"inner mls bytes", &sender).unwrap();

    assert!(matches!(
        unseal_group_payload(&sealed, &rival_branch_at_same_epoch),
        Err(PeelerError::DecryptFailed)
    ));
}

#[tokio::test]
async fn ordinary_delivery_still_converges_when_the_transport_seals_per_epoch() {
    // The visibility model must not break the uncontested path: a member that
    // shares the sender's epoch state peels and applies exactly as before.
    let mut alice = build_client(b"sealed-alice");
    let (mut bob, bob_storage) = build_client_with_storage(b"sealed-bob");
    let mut carol = build_client(b"sealed-carol");

    let bob_kp = bob.fresh_key_package().await.unwrap();
    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "sealed".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![bob.self_id()],
        })
        .await
        .unwrap();
    let welcome = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let welcome = seal_and_bind(&mut alice, &welcomes).remove(0);
            alice.confirm_published(pending).await.unwrap();
            welcome
        }
        other => panic!("unexpected create result: {other:?}"),
    };
    join_raw(&mut bob, welcome).await.unwrap();
    assert!(
        bob_storage
            .list_group_snapshots(&group_id)
            .unwrap()
            .contains(&"openmls-retained-anchor-1".to_string()),
        "a Welcome join must atomically retain its joined epoch for later sibling-branch peeling"
    );

    let carol_kp = carol.fresh_key_package().await.unwrap();
    let commit = match alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![carol_kp],
            initial_admins: vec![],
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution { msg, pending, .. } => {
            alice.confirm_published(pending).await.unwrap();
            msg
        }
        other => panic!("unexpected invite result: {other:?}"),
    };

    bob.ingest(route(commit, &group_id)).await.unwrap();
    bob.converge_stored_openmls_messages_at(&group_id, u64::MAX)
        .expect("an uncontested sealed commit must settle");

    assert_eq!(bob.epoch(&group_id).unwrap().0, 2);
    assert!(
        bob.members(&group_id)
            .unwrap()
            .iter()
            .any(|member| member.id == MemberId::new(pad32(b"sealed-carol"))),
        "the invited member must be visible after an ordinary sealed delivery"
    );
}

#[tokio::test]
async fn incumbent_adopts_a_deeper_rival_branch_whose_traffic_only_it_can_read() {
    // The split-brain shape. Two members commit from the same epoch; the rival
    // then stacks a second commit, making its branch strictly deeper. Every
    // message after the fork is sealed under the SENDER's branch state, so the
    // incumbent — which adopted its own branch — cannot read the rival's
    // follow-on commit at all. Its epoch-1 retained anchor unseals the rival's
    // ROOT (both branches share that state), but nothing this device has
    // entered unseals anything further along the rival branch.
    //
    // Branch selection ranks on valid commit depth, and depth is counted over
    // commits the device has actually stored. If unreadable traffic never
    // becomes readable, each committer scores only its own branch's depth,
    // every device settles "stable" on its own lineage, and the group never
    // heals. Convergence must therefore be able to read a candidate branch's
    // traffic under THAT candidate's state, not only under the state this
    // device happens to have adopted.
    // Fix the equal-depth race up front: the incumbent must win on the ordering
    // key, so only the rival branch's greater DEPTH can move it. Same-epoch
    // privileged commits order by committer identity, lower identity first.
    let (incumbent_id, rival_id) = {
        let (a, b) = (b"split-one".as_slice(), b"split-two".as_slice());
        if pad32(a) < pad32(b) { (a, b) } else { (b, a) }
    };

    let (mut incumbent, incumbent_storage) = build_client_with_storage(incumbent_id);
    let mut rival = build_client(rival_id);
    let mut david = build_client(b"split-david");
    let mut eve = build_client(b"split-eve");
    let mut frank = build_client(b"split-frank");

    let rival_kp = rival.fresh_key_package().await.unwrap();
    let (group_id, create) = incumbent
        .create_group(CreateGroupRequest {
            name: "split".into(),
            description: String::new(),
            members: vec![rival_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![rival.self_id()],
        })
        .await
        .unwrap();
    let welcome = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let welcome = seal_and_bind(&mut incumbent, &welcomes).remove(0);
            incumbent.confirm_published(pending).await.unwrap();
            welcome
        }
        other => panic!("unexpected create result: {other:?}"),
    };
    join_raw(&mut rival, welcome).await.unwrap();
    assert_eq!(incumbent.epoch(&group_id).unwrap().0, 1);
    assert_eq!(rival.epoch(&group_id).unwrap().0, 1);

    // The fork: both admins commit from epoch 1, neither having seen the other.
    let david_kp = david.fresh_key_package().await.unwrap();
    let eve_kp = eve.fresh_key_package().await.unwrap();
    let incumbent_pending = match incumbent
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![david_kp],
            initial_admins: vec![],
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution { pending, .. } => pending,
        other => panic!("unexpected incumbent invite result: {other:?}"),
    };
    let rival_root = match rival
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![eve_kp],
            initial_admins: vec![],
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution { msg, pending, .. } => {
            rival.confirm_published(pending).await.unwrap();
            msg
        }
        other => panic!("unexpected rival invite result: {other:?}"),
    };
    // Confirm the incumbent's own commit so it is on its own branch at epoch 2.
    incumbent
        .confirm_published(incumbent_pending)
        .await
        .unwrap();
    assert_eq!(incumbent.epoch(&group_id).unwrap().0, 2);

    // The rival branch grows deeper: a second commit from ITS epoch 2, sealed
    // under a state the incumbent has never entered.
    let frank_kp = frank.fresh_key_package().await.unwrap();
    let rival_follow_on = match rival
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![frank_kp],
            initial_admins: vec![],
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution { msg, pending, .. } => {
            rival.confirm_published(pending).await.unwrap();
            msg
        }
        other => panic!("unexpected rival follow-on result: {other:?}"),
    };
    assert_eq!(rival.epoch(&group_id).unwrap().0, 3);

    // The rival's ROOT shares the incumbent's epoch-1 state, so the retained
    // anchor unseals it and it enters convergence as a same-epoch rival.
    let root_outcome = incumbent
        .ingest(route(rival_root, &group_id))
        .await
        .unwrap();
    assert!(
        matches!(root_outcome, IngestOutcome::Buffered { .. }),
        "the rival root must enter convergence, got {root_outcome:?}"
    );
    // The follow-on is sealed under a state this device has never entered, so
    // direct ingest cannot read it at all. This is the premise of the test, not
    // a defect: only a pass that materializes the rival branch can unseal it.
    let follow_on_outcome = incumbent
        .ingest(route(rival_follow_on, &group_id))
        .await
        .unwrap();
    assert!(
        matches!(follow_on_outcome, IngestOutcome::TransportDeferred { .. }),
        "the rival follow-on must be unreadable at direct ingest, got {follow_on_outcome:?}"
    );

    // Drive the production drain past its quiescence window. Each pass may
    // reveal one further commit along the rival branch, so the drain is what
    // walks the branch — not a single canonicalization pass.
    for _ in 0..4 {
        incumbent
            .converge_and_drain_queued_outbound_intents(&group_id, u64::MAX)
            .await
            .unwrap();
    }

    assert_eq!(
        incumbent.epoch(&group_id).unwrap().0,
        3,
        "the incumbent must adopt the deeper rival branch"
    );
    let mut incumbent_members = member_ids(&incumbent, &group_id);
    let mut rival_members = member_ids(&rival, &group_id);
    incumbent_members.sort();
    rival_members.sort();
    assert_eq!(
        incumbent_members, rival_members,
        "both devices must end on the identical canonical state"
    );
    assert!(
        !incumbent_members.contains(&pad32(b"split-david")),
        "the abandoned own branch's invitee must be gone"
    );

    // The displaced own commit must stay reconsiderable: a peer that applied it
    // and never saw the rival branch can still make it win a later pass.
    let commit_states = stored_commit_states(&incumbent_storage, &group_id);
    assert!(
        commit_states.contains(&MessageState::ConvergenceDeferred),
        "the displaced own commit must be parked reconsiderable, got {commit_states:?}"
    );
    assert!(
        !commit_states.contains(&MessageState::EpochInvalidated),
        "no commit may be terminally invalidated by this reorg, got {commit_states:?}"
    );
}

fn member_ids(engine: &Engine<SqliteAccountStorage>, group_id: &GroupId) -> Vec<Vec<u8>> {
    engine
        .members(group_id)
        .unwrap()
        .iter()
        .map(|member| member.id.as_slice().to_vec())
        .collect()
}

/// States of every stored MLS-wire commit row for the group.
fn stored_commit_states(storage: &SqliteAccountStorage, group_id: &GroupId) -> Vec<MessageState> {
    storage
        .list_messages(group_id, EpochId(0))
        .unwrap()
        .into_iter()
        .filter(|record| {
            StoredMessagePayload::decode(&record.payload)
                .ok()
                .and_then(|payload| payload.as_openmls_wire().cloned())
                .is_some_and(|message| is_commit(&message.payload))
        })
        .map(|record| record.state)
        .collect()
}

fn is_commit(mls_bytes: &[u8]) -> bool {
    use openmls::prelude::{MlsMessageIn, tls_codec::Deserialize as _};
    let Ok(message) = MlsMessageIn::tls_deserialize_exact(mls_bytes) else {
        return false;
    };
    match message.extract() {
        openmls::prelude::MlsMessageBodyIn::PrivateMessage(private) => {
            private.content_type() == openmls::prelude::ContentType::Commit
        }
        openmls::prelude::MlsMessageBodyIn::PublicMessage(public) => {
            public.content_type() == openmls::prelude::ContentType::Commit
        }
        _ => false,
    }
}

/// A re-opened eviction-era row the device can no longer peel enters the
/// deferred-peel lifecycle instead of sitting `Retryable` forever.
///
/// The re-join repair re-opens the raw transport rows the eviction era refused
/// (`openmls_projection::reopen_rows_refused_by_the_removed_copy`) so the
/// join's own replay can process them. Under the pass-through `MockPeeler`
/// every such row peels, which hides the real production shape: the wrapper is
/// sealed under the sender's per-epoch exporter secret, and a message published
/// while this device was removed was sealed under an epoch state the
/// replacement copy never entered. That peel cannot succeed. The row must then
/// land in the bounded deferred-peel lifecycle — which has a residence deadline
/// that eventually retires it — and must never be left retained with nothing
/// able to move it. The group must also stay live: an unreadable eviction-era
/// row is not evidence of anything.
#[tokio::test]
async fn a_reopened_row_this_copy_can_no_longer_peel_lands_in_the_deferred_peel_lifecycle() {
    let mut alice = build_client(b"sealed-alice-evict");
    let (mut bob, bob_storage) = build_client_with_storage(b"sealed-bob-evict");

    let bob_kp = bob.fresh_key_package().await.unwrap();
    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "sealed-evict".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let welcome = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let welcome = seal_and_bind(&mut alice, &welcomes).remove(0);
            alice.confirm_published(pending).await.unwrap();
            welcome
        }
        other => panic!("unexpected create result: {other:?}"),
    };
    join_raw(&mut bob, welcome).await.unwrap();

    // Alice removes bob and he realizes it.
    let removal = match alice
        .send(SendIntent::RemoveMembers {
            group_id: group_id.clone(),
            members: vec![bob.self_id()],
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution { msg, pending, .. } => {
            alice.confirm_published(pending).await.unwrap();
            msg
        }
        other => panic!("unexpected remove result: {other:?}"),
    };
    bob.ingest(route(removal, &group_id)).await.unwrap();
    bob.converge_stored_openmls_messages_at(&group_id, u64::MAX)
        .unwrap();
    assert!(bob_storage.get_group(&group_id).unwrap().removed);
    bob.drain_events();

    // The group keeps committing while bob is gone. This one is sealed under
    // an epoch state his replacement copy will never hold.
    let era_commit = match alice
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution { msg, pending, .. } => {
            alice.confirm_published(pending).await.unwrap();
            msg
        }
        other => panic!("unexpected self-update result: {other:?}"),
    };
    let routed_era = route(era_commit, &group_id);

    // A pre-#1840 build recorded it `Failed`; that row is what this device
    // wakes up holding.
    let refused_at = bob_storage.get_group(&group_id).unwrap().epoch;
    bob_storage
        .put_message(&cgka_traits::message::MessageRecord {
            id: routed_era.id.clone(),
            group_id: group_id.clone(),
            epoch: refused_at,
            state: MessageState::Failed,
            payload: StoredMessagePayload::raw_transport(routed_era.clone())
                .encode()
                .unwrap(),
            deferred_peel: None,
        })
        .unwrap();

    // The admin re-adds bob and he joins.
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let rejoin_welcome = match alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![bob_kp],
            initial_admins: vec![],
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution {
            welcomes, pending, ..
        } => {
            let welcome = seal_and_bind(&mut alice, &welcomes).remove(0);
            alice.confirm_published(pending).await.unwrap();
            welcome
        }
        other => panic!("unexpected invite result: {other:?}"),
    };
    join_raw(&mut bob, rejoin_welcome).await.unwrap();
    let events = bob.drain_events();

    let state = bob_storage.get_message(&routed_era.id).unwrap().state;
    assert_eq!(
        state,
        MessageState::PeelDeferred,
        "an unpeelable re-opened row must leave `Retryable` for the bounded \
         deferred-peel lifecycle, whose residence deadline eventually retires it"
    );
    assert!(
        !bob_storage.get_group(&group_id).unwrap().unrecoverable,
        "an unreadable eviction-era row is evidence of nothing and must not halt the group"
    );
    assert!(
        !events.iter().any(|event| matches!(
            event,
            cgka_traits::engine::GroupEvent::GroupUnrecoverable { .. }
        )),
        "got {events:?}"
    );
    assert_eq!(
        bob.epoch(&group_id).unwrap(),
        alice.epoch(&group_id).unwrap(),
        "the re-joined copy is live at the group's epoch"
    );
}

/// Wall-clock second the re-add Welcome in the tests below is minted at.
const WELCOME_CREATED_AT: u64 = 1_700_000_000;
/// The first envelope time that is not possibly this copy's pre-Welcome
/// history (`Group::transport_message_predates_local_copy`).
const PAST_THE_WELCOME_MARGIN: u64 =
    WELCOME_CREATED_AT + cgka_traits::group::PRE_WELCOME_CLOCK_SKEW_SECS;

/// Route a group message and stamp the envelope time the transport carries.
fn route_at(msg: TransportMessage, group_id: &GroupId, at: u64) -> TransportMessage {
    TransportMessage {
        timestamp: Timestamp(at),
        ..route(msg, group_id)
    }
}

/// Stamp a Welcome with the invitation time the sender signed it at.
fn welcome_created_at(msg: TransportMessage, at: u64) -> TransportMessage {
    TransportMessage {
        timestamp: Timestamp(at),
        ..msg
    }
}

fn chat_payload(engine: &Engine<SqliteAccountStorage>, body: &str) -> Vec<u8> {
    cgka_traits::app_event::MarmotAppEvent::new(
        hex::encode(engine.self_id().as_slice()),
        WELCOME_CREATED_AT,
        cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        body.to_string(),
    )
    .encode()
    .expect("test app event encodes")
}

/// Commit one group evolution and confirm it published.
async fn evolve(engine: &mut Engine<SqliteAccountStorage>, intent: SendIntent) -> TransportMessage {
    match engine.send(intent).await.unwrap() {
        SendResult::GroupEvolution { msg, pending, .. } => {
            engine.confirm_published(pending).await.unwrap();
            msg
        }
        other => panic!("expected GroupEvolution, got {other:?}"),
    }
}

async fn chat(
    engine: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
    body: &str,
) -> TransportMessage {
    let payload = chat_payload(engine, body);
    match engine
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload,
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap()
    {
        SendResult::ApplicationMessage { msg, .. } => msg,
        other => panic!("expected ApplicationMessage, got {other:?}"),
    }
}

/// Create a two-member group, remove bob, and let him realize the removal.
/// Returns the pair plus bob's storage and the group id.
async fn alice_and_a_removed_bob(
    tag: &[u8],
) -> (
    Engine<SqliteAccountStorage>,
    Engine<SqliteAccountStorage>,
    SqliteAccountStorage,
    GroupId,
) {
    let mut alice = build_client(&[b"sealed-alice-", tag].concat());
    let (mut bob, bob_storage) = build_client_with_storage(&[b"sealed-bob-", tag].concat());

    let bob_kp = bob.fresh_key_package().await.unwrap();
    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: String::from_utf8_lossy(tag).into_owned(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let welcome = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let welcome = seal_and_bind(&mut alice, &welcomes).remove(0);
            alice.confirm_published(pending).await.unwrap();
            welcome
        }
        other => panic!("unexpected create result: {other:?}"),
    };
    join_raw(&mut bob, welcome).await.unwrap();

    let removal = evolve(
        &mut alice,
        SendIntent::RemoveMembers {
            group_id: group_id.clone(),
            members: vec![bob.self_id()],
        },
    )
    .await;
    bob.ingest(route(removal, &group_id)).await.unwrap();
    bob.converge_stored_openmls_messages_at(&group_id, u64::MAX)
        .unwrap();
    assert!(bob_storage.get_group(&group_id).unwrap().removed);
    bob.drain_events();

    (alice, bob, bob_storage, group_id)
}

/// Re-add bob and hand back the Welcome stamped with its invitation time.
async fn readd(
    alice: &mut Engine<SqliteAccountStorage>,
    bob: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
    created_at: u64,
) -> TransportMessage {
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let welcome = match alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![bob_kp],
            initial_admins: vec![],
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution {
            welcomes, pending, ..
        } => {
            let welcome = seal_and_bind(alice, &welcomes).remove(0);
            alice.confirm_published(pending).await.unwrap();
            welcome
        }
        other => panic!("unexpected invite result: {other:?}"),
    };
    welcome_created_at(welcome, created_at)
}

fn deferred_rows(storage: &SqliteAccountStorage, group_id: &GroupId) -> usize {
    storage
        .list_messages_in_states(group_id, &[MessageState::PeelDeferred], EpochId(0))
        .unwrap()
        .len()
}

/// "Unopenable" is not "below this copy's history".
///
/// A message sealed under an epoch whose commit has not arrived yet is just as
/// opaque as one from the gap, and refusing it would drop live traffic on the
/// floor. The floor must separate the two on the only axis that distinguishes
/// them — the envelope time against this copy's Welcome — and leave everything
/// at or after the Welcome in the deferred lifecycle, where the commit's
/// arrival re-peels it.
#[tokio::test]
async fn unopenable_traffic_from_an_epoch_this_copy_has_not_reached_still_defers() {
    let (mut alice, mut bob, bob_storage, group_id) = alice_and_a_removed_bob(b"future").await;

    let welcome = readd(&mut alice, &mut bob, &group_id, WELCOME_CREATED_AT).await;
    join_raw(&mut bob, welcome).await.unwrap();
    let mut events = bob.drain_events();

    // Alice advances the group and speaks from the new epoch. Bob is served
    // the message first; its commit is still in flight.
    let commit = route_at(
        evolve(
            &mut alice,
            SendIntent::SelfUpdate {
                group_id: group_id.clone(),
            },
        )
        .await,
        &group_id,
        WELCOME_CREATED_AT + 60,
    );
    let expected_payload = chat_payload(&alice, "from the epoch ahead");
    let ahead = route_at(
        chat(&mut alice, &group_id, "from the epoch ahead").await,
        &group_id,
        WELCOME_CREATED_AT + 90,
    );

    let outcome = bob.ingest(ahead.clone()).await.unwrap();
    assert!(
        matches!(outcome, IngestOutcome::TransportDeferred { .. }),
        "a message this copy cannot open YET must keep its retry, got {outcome:?}"
    );
    assert_eq!(deferred_rows(&bob_storage, &group_id), 1);

    bob.ingest(commit).await.unwrap();
    bob.converge_stored_openmls_messages_at(&group_id, u64::MAX)
        .unwrap();
    events.extend(bob.drain_events());

    bob.retry_deferred_peels(&group_id).await.unwrap();
    events.extend(bob.drain_events());
    let mut delivered = 0;
    for event in events {
        if let cgka_traits::engine::GroupEvent::MessageReceived {
            group_id: id,
            sender,
            epoch,
            payload,
            ..
        } = event
        {
            assert_eq!(id, group_id);
            assert_eq!(sender, alice.self_id());
            assert_eq!(epoch, alice.epoch(&group_id).unwrap());
            assert_eq!(payload, expected_payload);
            delivered += 1;
        }
    }
    assert_eq!(
        delivered, 1,
        "the deferred application must deliver exactly once"
    );
    assert_eq!(
        deferred_rows(&bob_storage, &group_id),
        0,
        "and it leaves the deferred lifecycle"
    );
}

/// An unopenable row from before this copy's Welcome is released quietly.
///
/// A device removed at epoch N and re-added at N+k is served the whole gap by
/// relay redelivery and by the re-join replay, and none of it peels: the
/// install epoch's secrets only exist from the Add commit onward. Those rows
/// are still retained and still released on their own budget — nothing about
/// that changes, because pre-peel this seam cannot tell a commit from an
/// application message, and an application message carries its sender's
/// compose time, which the offline outbox can leave hours behind the moment it
/// actually went out. Refusing on time would eventually drop a live message
/// for good.
///
/// What the timestamp is good enough for is the *notification*. A release
/// raises `TransportObjectResourceRefused`, which the application reads as
/// recovery evidence and arms a history backfill from. For traffic older than
/// this copy's Welcome that backfill can only re-fetch history this copy can
/// never open, so the release happens either way and only the announcement is
/// suppressed — a wrong guess delays recovery evidence but loses no message.
#[tokio::test]
async fn a_released_row_older_than_this_copys_welcome_raises_no_refusal() {
    let (mut alice, mut bob, bob_storage, group_id) = alice_and_a_removed_bob(b"release").await;

    let welcome = readd(&mut alice, &mut bob, &group_id, WELCOME_CREATED_AT).await;
    join_raw(&mut bob, welcome).await.unwrap();
    bob.drain_events();

    // Alice advances and speaks from the new epoch; the commit is withheld, so
    // neither message peels on bob's copy. They differ only in envelope time.
    let _withheld = evolve(
        &mut alice,
        SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        },
    )
    .await;
    let predating = route_at(
        chat(&mut alice, &group_id, "from before this copy").await,
        &group_id,
        WELCOME_CREATED_AT - 4 * 3600,
    );
    let live = route_at(
        chat(&mut alice, &group_id, "from after this copy").await,
        &group_id,
        PAST_THE_WELCOME_MARGIN + 60,
    );
    // Their residence budget is spent the moment they are retained.
    bob.set_deferred_peel_residence_ms(0);
    for msg in [&predating, &live] {
        assert!(
            matches!(
                bob.ingest(msg.clone()).await.unwrap(),
                IngestOutcome::TransportDeferred { .. }
            ),
            "both rows are retained: a timestamp is never grounds to refuse one"
        );
    }
    assert_eq!(deferred_rows(&bob_storage, &group_id), 2);
    bob.drain_events();

    let mut events = Vec::new();
    for _ in 0..8 {
        bob.retry_deferred_peels(&group_id).await.unwrap();
        events.extend(bob.drain_events());
        if deferred_rows(&bob_storage, &group_id) == 0 {
            break;
        }
    }

    assert_eq!(
        deferred_rows(&bob_storage, &group_id),
        0,
        "both rows are released on the same budget"
    );
    let refused: Vec<_> = events
        .into_iter()
        .filter_map(|event| match event {
            cgka_traits::engine::GroupEvent::TransportObjectResourceRefused {
                message_id, ..
            } => Some(message_id),
            _ => None,
        })
        .collect();
    assert_eq!(
        refused,
        vec![live.id.clone()],
        "only the row that could plausibly be this copy's history announces its release"
    );
}

/// A budget-expired deferred row that predates this copy's Welcome deletes its
/// engine row without journaling a replay release or arming an epoch gap
/// (mdk#3536, mdk#3535).
#[tokio::test]
async fn a_released_row_older_than_this_copys_welcome_arms_no_epoch_gap() {
    let (mut alice, mut bob, bob_storage, group_id) = alice_and_a_removed_bob(b"journal").await;

    let welcome = readd(&mut alice, &mut bob, &group_id, WELCOME_CREATED_AT).await;
    join_raw(&mut bob, welcome).await.unwrap();
    bob.drain_events();
    // From here on an application owns this database's released messages.
    bob_storage
        .app_storage()
        .ensure_account_projection("bob")
        .unwrap();
    assert!(
        bob_storage
            .consume_released_transport_receipts()
            .unwrap()
            .is_empty()
    );

    let _withheld = evolve(
        &mut alice,
        SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        },
    )
    .await;
    let predating = TransportMessage {
        // A transport event id, as the app's recovery inventory keys it.
        id: MessageId::new(vec![0x5a; 32]),
        ..route_at(
            chat(&mut alice, &group_id, "from before this copy").await,
            &group_id,
            WELCOME_CREATED_AT,
        )
    };
    bob.set_deferred_peel_residence_ms(0);
    assert!(matches!(
        bob.ingest(predating.clone()).await.unwrap(),
        IngestOutcome::TransportDeferred { .. }
    ));
    // The app places a retained delivery in its recovery inventory. Budget
    // expiry preserves that inventory row and arms no epoch gap.
    bob_storage
        .app_storage()
        .record_reconciliation_items(std::iter::once((
            &storage_sqlite::TransportReconciliationRoute::Group([7; 32]),
            &storage_sqlite::TransportReconciliationItem {
                event_id: predating.id.as_slice().try_into().unwrap(),
                created_at: unix_seconds_now(),
            },
        )))
        .unwrap();
    for _ in 0..8 {
        bob.retry_deferred_peels(&group_id).await.unwrap();
        if deferred_rows(&bob_storage, &group_id) == 0 {
            break;
        }
    }
    assert_eq!(
        deferred_rows(&bob_storage, &group_id),
        0,
        "the row is released"
    );

    assert!(
        bob_storage
            .consume_released_transport_receipts()
            .unwrap()
            .is_empty(),
        "budget expiry does not journal a replay release"
    );
    assert!(
        bob_storage
            .app_storage()
            .pending_epoch_backfill_intents()
            .unwrap()
            .is_empty(),
        "and it arms no epoch gap"
    );
}
fn unix_seconds_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock after the Unix epoch")
        .as_secs()
}

/// A Welcome dated in the future records this device's clock, not the claim.
///
/// The value is the NIP-59 welcome rumor's `created_at`, and no relay validates
/// it. An inviter running fast — or lying outright — would otherwise place the
/// floor ahead of every message that follows, and the copy would treat its own
/// live traffic as the group's history.
#[tokio::test]
async fn a_welcome_dated_in_the_future_is_clamped_to_this_devices_clock() {
    let (mut alice, mut bob, bob_storage, group_id) = alice_and_a_removed_bob(b"clamp").await;

    let far_future = u64::MAX;
    let welcome = readd(&mut alice, &mut bob, &group_id, far_future).await;
    let before_join = unix_seconds_now();
    join_raw(&mut bob, welcome).await.unwrap();
    let after_join = unix_seconds_now();

    let recorded = bob_storage
        .get_group(&group_id)
        .unwrap()
        .local_copy_welcome_created_at
        .expect("a welcome-installed copy records its invitation time");
    assert!(
        (before_join..=after_join).contains(&recorded.0),
        "an unvalidated future claim is replaced by this device's clock at the join, got {recorded:?}"
    );
    assert!(
        !bob_storage
            .get_group(&group_id)
            .unwrap()
            .transport_message_predates_local_copy(cgka_traits::transport::Timestamp(
                recorded.0 + cgka_traits::group::PRE_WELCOME_CLOCK_SKEW_SECS
            )),
        "and nothing arriving once the skew margin has passed may look like this copy's history"
    );
}

/// Retained undecryptable rows are durable stall evidence a later process can
/// rebuild (mdk#2257). They carry the same filter live detection applies: a row
/// older than this copy's Welcome is expected history, not evidence this device
/// is behind, so it is skipped before the limit counts.
#[tokio::test]
async fn deferred_stall_evidence_lists_current_epoch_rows_newer_than_the_welcome() {
    let (mut alice, mut bob, bob_storage, group_id) = alice_and_a_removed_bob(b"evidence").await;

    let welcome = readd(&mut alice, &mut bob, &group_id, WELCOME_CREATED_AT).await;
    join_raw(&mut bob, welcome).await.unwrap();
    bob.drain_events();
    let bob_epoch = bob.group_record(&group_id).unwrap().epoch;

    // Alice advances with the commit withheld, so nothing she says next peels
    // on bob's copy.
    let _withheld = evolve(
        &mut alice,
        SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        },
    )
    .await;
    let predating = route_at(
        chat(&mut alice, &group_id, "from before this copy").await,
        &group_id,
        WELCOME_CREATED_AT - 4 * 3600,
    );
    let first = route_at(
        chat(&mut alice, &group_id, "first after this copy").await,
        &group_id,
        PAST_THE_WELCOME_MARGIN + 60,
    );
    let second = route_at(
        chat(&mut alice, &group_id, "second after this copy").await,
        &group_id,
        PAST_THE_WELCOME_MARGIN + 90,
    );
    for msg in [&predating, &first, &second] {
        assert!(matches!(
            bob.ingest(msg.clone()).await.unwrap(),
            IngestOutcome::TransportDeferred { .. }
        ));
    }
    assert_eq!(deferred_rows(&bob_storage, &group_id), 3);

    let evidence = bob.deferred_stall_evidence(&group_id, 8).unwrap();
    assert_eq!(evidence.epoch, bob_epoch);
    assert_eq!(
        evidence.lineage,
        cgka_traits::ingest::DeferralLineage::Uncontested
    );
    let mut ids = evidence
        .rows
        .iter()
        .map(|row| row.message_id.as_slice().to_vec())
        .collect::<Vec<_>>();
    ids.sort();
    let mut expected = vec![first.id.as_slice().to_vec(), second.id.as_slice().to_vec()];
    expected.sort();
    assert_eq!(
        ids, expected,
        "only rows newer than the Welcome are evidence"
    );
    assert!(
        evidence
            .rows
            .iter()
            .all(|row| row.transport_timestamp.0 > PAST_THE_WELCOME_MARGIN),
        "each row carries its transport timestamp"
    );

    assert_eq!(
        bob.deferred_stall_evidence(&group_id, 1)
            .unwrap()
            .rows
            .len(),
        1,
        "the limit bounds the rows returned"
    );
}

/// Evicting an old `PeelDeferred` row on its residence or retry budget deletes
/// the engine row without journaling a replay release, retiring `seen_events`,
/// deleting recovery inventory, uncovering coverage, or arming an epoch gap
/// (even when the row has no inventory record, e.g. after 30-day retention).
#[tokio::test]
async fn expired_deferred_row_arms_no_epoch_gap_and_keeps_inventory() {
    let (mut alice, mut bob, bob_storage, group_id) = alice_and_a_removed_bob(b"expired").await;

    let welcome = readd(&mut alice, &mut bob, &group_id, WELCOME_CREATED_AT).await;
    join_raw(&mut bob, welcome).await.unwrap();
    bob.drain_events();
    bob_storage
        .app_storage()
        .ensure_account_projection("bob")
        .unwrap();
    assert!(
        bob_storage
            .consume_released_transport_receipts()
            .unwrap()
            .is_empty()
    );

    let _withheld = evolve(
        &mut alice,
        SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        },
    )
    .await;
    let route = storage_sqlite::TransportReconciliationRoute::Group([9; 32]);
    let with_inventory = TransportMessage {
        id: MessageId::new(vec![0x61; 32]),
        ..route_at(
            chat(&mut alice, &group_id, "post-welcome with inventory").await,
            &group_id,
            PAST_THE_WELCOME_MARGIN + 60,
        )
    };
    let without_inventory = TransportMessage {
        id: MessageId::new(vec![0x62; 32]),
        ..route_at(
            chat(&mut alice, &group_id, "post-welcome without inventory").await,
            &group_id,
            PAST_THE_WELCOME_MARGIN + 120,
        )
    };
    bob.set_deferred_peel_residence_ms(0);
    for msg in [&with_inventory, &without_inventory] {
        assert!(matches!(
            bob.ingest(msg.clone()).await.unwrap(),
            IngestOutcome::TransportDeferred { .. }
        ));
    }
    let item_ts = unix_seconds_now();
    bob_storage
        .app_storage()
        .record_reconciliation_items(std::iter::once((
            &route,
            &storage_sqlite::TransportReconciliationItem {
                event_id: with_inventory.id.as_slice().try_into().unwrap(),
                created_at: item_ts,
            },
        )))
        .unwrap();
    let seen_ids = [
        hex::encode(with_inventory.id.as_slice()),
        hex::encode(without_inventory.id.as_slice()),
    ];
    let mut projection = bob_storage
        .app_storage()
        .load_account_projection_state("bob", 100)
        .unwrap();
    projection.seen_events.extend(seen_ids.iter().cloned());
    bob_storage
        .app_storage()
        .save_account_projection_state(&projection, 100, item_ts)
        .unwrap();

    for _ in 0..8 {
        bob.retry_deferred_peels(&group_id).await.unwrap();
        if deferred_rows(&bob_storage, &group_id) == 0 {
            break;
        }
    }
    assert_eq!(deferred_rows(&bob_storage, &group_id), 0);

    assert!(
        bob_storage
            .consume_released_transport_receipts()
            .unwrap()
            .is_empty(),
        "budget-expired rows must not journal a replay release or retire seen_events"
    );
    let seen_after = bob_storage
        .app_storage()
        .load_account_projection_state("bob", 100)
        .unwrap()
        .seen_events;
    for id_hex in &seen_ids {
        assert!(
            seen_after.contains(id_hex),
            "seen_events receipt must survive budget expiry"
        );
    }
    assert!(
        bob_storage
            .app_storage()
            .pending_epoch_backfill_intents()
            .unwrap()
            .is_empty(),
        "budget-expired deferred rows must arm no epoch gap even without inventory"
    );
    let kept = bob_storage
        .app_storage()
        .transport_reconciliation_inventory(&route, 0)
        .unwrap();
    assert_eq!(
        kept.items.len(),
        1,
        "budget-expired deferred rows must keep their recovery inventory so the runner does not bounce them back"
    );
    assert_eq!(
        kept.items[0].event_id.as_slice(),
        with_inventory.id.as_slice()
    );
}

/// A message recovered under a candidate branch's peel context must still be
/// held to this copy's history floor (`join_epoch` / `local_copy_install_epoch`).
///
/// Before #3793, `recovered_from_candidate_branch` buffered straight into
/// convergence ahead of `epoch_below_this_copys_history`, and graph seeding
/// checked only `retained_anchor_epoch`. A commit claiming an epoch before the
/// joiner's own history therefore steered convergence onto an absent anchor and
/// durably halted a healthy group as `Unrecoverable`.
#[tokio::test]
async fn candidate_branch_recovery_enforces_copy_history_floor() {
    use cgka_traits::engine::GroupEvent;
    use cgka_traits::transport::TransportSource;
    use sha2::{Digest, Sha256};

    let (mut alice, _alice_storage) = build_client_with_storage(b"cb-floor-alice");
    let (mut bob, _bob_storage) = build_client_with_storage(b"cb-floor-bob");
    let (mut carol, carol_storage) = build_client_with_storage(b"cb-floor-carol");

    let bob_kp = bob.fresh_key_package().await.unwrap();
    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "cb-history-floor".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![bob.self_id()],
        })
        .await
        .unwrap();
    let bob_welcome = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let welcome = seal_and_bind(&mut alice, &welcomes).remove(0);
            alice.confirm_published(pending).await.unwrap();
            welcome
        }
        other => panic!("unexpected create result: {other:?}"),
    };
    join_raw(&mut bob, bob_welcome).await.unwrap();
    assert_eq!(alice.epoch(&group_id).unwrap(), EpochId(1));

    let snapshot_of = |engine: &Engine<SqliteAccountStorage>| {
        let ctx = engine.group_context(&group_id).unwrap();
        let secret: [u8; 32] = ctx
            .exporter_secret(GROUP_EVENT_EXPORTER_KEY, 32)
            .unwrap()
            .as_slice()
            .try_into()
            .unwrap();
        test_context(ctx.epoch().0, &secret)
    };

    // Capture Alice's epoch-1 context before inviting Carol so we can unseal
    // the epoch-1 commit bytes and re-seal them under Bob's later rival branch.
    let epoch1_ctx = snapshot_of(&alice);

    // Carol joins late at epoch 2 (`join_epoch == 2`, `local_copy_install_epoch == 2`).
    let carol_kp = carol.fresh_key_package().await.unwrap();
    let (invite_commit, carol_welcome) = match alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![carol_kp],
            initial_admins: vec![],
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution {
            msg,
            pending,
            welcomes,
        } => {
            let welcome = seal_and_bind(&mut alice, &welcomes).remove(0);
            alice.confirm_published(pending).await.unwrap();
            (msg, welcome)
        }
        other => panic!("unexpected invite result: {other:?}"),
    };
    join_raw(&mut carol, carol_welcome).await.unwrap();
    carol.drain_events();
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(2));
    assert_eq!(
        carol_storage.get_group(&group_id).unwrap().join_epoch,
        EpochId(2)
    );
    assert_eq!(
        carol_storage
            .get_group(&group_id)
            .unwrap()
            .local_copy_install_epoch,
        EpochId(2)
    );

    // Bob catches up to epoch 2, then Alice and Bob fork at epoch 2.
    bob.ingest(route(invite_commit.clone(), &group_id))
        .await
        .unwrap();
    bob.converge_stored_openmls_messages_at(&group_id, u64::MAX)
        .unwrap();
    assert_eq!(bob.epoch(&group_id).unwrap(), EpochId(2));

    let alice_branch_commit = evolve(
        &mut alice,
        SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        },
    )
    .await;
    let bob_rival_commit = evolve(
        &mut bob,
        SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        },
    )
    .await;
    let bob_rival_epoch3_ctx = snapshot_of(&bob);

    // Carol adopts Alice's epoch-2 commit (now at epoch 3), then buffers Bob's
    // epoch-2 rival so Carol's graph is contested with a candidate-branch
    // context for Bob's epoch-3 tip.
    carol
        .ingest(route(alice_branch_commit, &group_id))
        .await
        .unwrap();
    carol
        .converge_stored_openmls_messages_at(&group_id, u64::MAX)
        .unwrap();
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(3));

    let rival_outcome = carol
        .ingest(route(bob_rival_commit, &group_id))
        .await
        .unwrap();
    assert!(
        matches!(rival_outcome, IngestOutcome::Buffered { .. }),
        "bob's epoch-2 rival must enter convergence; got {rival_outcome:?}"
    );

    // Re-seal the epoch-1 commit bytes (below Carol's join_epoch = 2) under
    // Bob's rival epoch-3 context so Carol can only peel it via candidate-branch
    // recovery.
    let epoch1_mls_bytes = unseal_group_payload(&invite_commit.payload, &epoch1_ctx).unwrap();
    let content_id = MessageId::new(Sha256::digest(&epoch1_mls_bytes).to_vec());
    let sealed_below_floor = seal_group_payload(&epoch1_mls_bytes, &bob_rival_epoch3_ctx).unwrap();
    let raw_msg_id = MessageId::new(Sha256::digest(&sealed_below_floor).to_vec());
    let below_floor_msg = TransportMessage {
        id: raw_msg_id.clone(),
        payload: sealed_below_floor,
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("candidate-branch-below-floor".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
    };

    // Direct ingest cannot peel under Alice's branch, so the message defers.
    let deferred = carol.ingest(below_floor_msg).await.unwrap();
    assert!(
        matches!(deferred, IngestOutcome::TransportDeferred { .. }),
        "rival-branch-sealed message must defer on direct ingest; got {deferred:?}"
    );

    // Drive deferred-peel recovery (which unseals via Bob's candidate branch)
    // and convergence to settlement.
    for _ in 0..4 {
        let _ = carol
            .converge_and_drain_queued_outbound_intents(&group_id, u64::MAX)
            .await
            .unwrap();
    }
    let settled = carol
        .converge_stored_openmls_messages_at(&group_id, u64::MAX)
        .unwrap();

    // Confirm candidate-branch recovery actually peeled the deferred wrapper
    // and routed the inner below-floor commit to stale terminal rejection.
    assert_ne!(
        carol_storage.get_message(&raw_msg_id).unwrap().state,
        MessageState::PeelDeferred,
        "deferred wrapper must leave PeelDeferred once candidate-branch recovery runs"
    );
    assert_eq!(
        carol_storage.get_message(&content_id).unwrap().state,
        MessageState::Failed,
        "recovered below-floor commit must land in terminal Failed stale rejection"
    );
    assert!(
        settled.errors.is_empty(),
        "a below-history commit recovered under a candidate branch must not trigger convergence errors; got {:?}",
        settled.errors
    );
    assert!(
        !carol_storage.get_group(&group_id).unwrap().unrecoverable,
        "a healthy late joiner must never become Unrecoverable from a below-history commit recovered under a candidate branch"
    );
    let events = carol.drain_events();
    assert!(
        !events.iter().any(|event| matches!(
            event,
            GroupEvent::GroupUnrecoverable { group_id: halted } if halted == &group_id
        )),
        "must not emit GroupUnrecoverable; got {events:?}"
    );
    assert_eq!(carol.epoch(&group_id).unwrap(), EpochId(3));
}
