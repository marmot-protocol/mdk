//! Publish-before-apply round trips.
//!
//! Covers the four shapes the new `confirm_published` / `publish_failed`
//! contract introduces:
//!
//! 1. `do_send_invite` + `publish_failed` rolls back the projected member
//!    set so the group is immediately re-usable for a fresh invite.
//! 2. `do_upgrade_group_capabilities` + `publish_failed` rolls back the
//!    projected `RequiredCapabilities`.
//! 3. `do_create_group` + `publish_failed` discards the staged add and
//!    leaves the group at solo.
//! 4. Double-confirm and confirm-after-fail both error with
//!    `EngineError::UnknownPending`.

#![expect(
    clippy::disallowed_methods,
    reason = "tests read stored records and OpenMLS state directly to assert what the engine persisted"
)]

use cgka_engine::canonicalization::CanonicalizationPolicy;
#[cfg(feature = "test-policy-overrides")]
use cgka_engine::convergence::ConvergencePolicy;
use cgka_engine::feature_registry::FeatureRegistry;
use cgka_engine::message_processor::MAX_QUEUED_OUTBOUND_INTENTS_PER_GROUP;
use cgka_engine::{ConvergenceClock, Engine, EngineBuilder, ManualConvergenceClock};
use cgka_traits::EngineError;
use cgka_traits::OutboundFanout;
use cgka_traits::capabilities::{Capability, CapabilityRequirement, Feature, RequirementLevel};
use cgka_traits::engine::{CgkaEngine, CreateGroupRequest, SendIntent, SendResult};
use cgka_traits::error::PeelerError;
use cgka_traits::group::Group;
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::ingest::{IngestOutcome, PeeledContent, PeeledMessage};
use cgka_traits::maintenance::{
    DurableGroupEvolution, DurableTransportFanout, GroupEvolutionPhase, GroupMaintenanceState,
    KeyPackageLifecycleState, MaintenanceObligation, MaintenancePhase, PeriodicMaintenancePolicy,
};
use cgka_traits::message::{MessageRecord, MessageState, StoredMessagePayload};
use cgka_traits::peeler::TransportPeeler;
use cgka_traits::storage::{
    AccountDeviceHistoryKey, AccountDeviceHistoryKeyStorage, AccountDeviceSignerBinding,
    AccountDeviceSignerStorage, CapabilityStorage, CommittedMembers, CommittedRoster,
    CommittedRosterStorage, CommittedRosterWrite, ConvergencePassStorage, ConvergencePolicyStorage,
    DeviceGroupWelcomeExpectation, DeviceGroupWelcomeStorage, DisbandCandidate,
    DisbandCandidateStorage, DisbandRequest, DisbandRequestStatus, DisbandRequestStorage,
    DisbandTombstoneStorage, GroupStateCheckpointRef, GroupStorage, KeyPackageBundleStorage,
    LeaveRequest, LeaveRequestStorage, MaintenanceStorage, MemberValidationCacheStorage,
    MessageStorage, OutboundFanoutStorage, OutboundIntentStorage, QueuedOutboundIntent,
    RosterRevision, StorageError, StorageProvider, StorageResult, StoredKeyPackageBundle,
    WelcomeStorage,
};
use cgka_traits::transport::{
    EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
};
use cgka_traits::types::{Backend, EpochId, GroupId, MemberId, MessageId};
use cgka_traits::welcome::PendingWelcome;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use storage_sqlite::SqliteAccountStorage;

#[path = "publish_lifecycle/change_not_delivered.rs"]
mod change_not_delivered;
#[path = "publish_lifecycle/late_descriptor.rs"]
mod late_descriptor;

use crate::support;
use support::committed_roster::checked_committed_roster;
use support::proof_signer;
use support::raw_inbox::{ingest_raw, join_raw, raw_unseal, seal_and_bind};

fn pad32(name: &[u8]) -> Vec<u8> {
    // Marmot credential identities MUST be a valid 32-byte x-only secp256k1
    // public key (spec/foundation/identity.md). Derive one deterministically
    // from the ergonomic label so admin/member tracking stays stable across a
    // run while the engine accepts the identity.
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

fn hash_id(bytes: &[u8]) -> MessageId {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    bytes.hash(&mut h);
    MessageId::new(h.finish().to_be_bytes().to_vec())
}

struct MockPeeler;

fn stored_mls_group(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
) -> openmls::group::MlsGroup {
    openmls::group::MlsGroup::load(
        storage.mls_storage(),
        &openmls::group::GroupId::from_slice(group_id.as_slice()),
    )
    .unwrap()
    .expect("the actual persisted MLS group")
}

fn sorted_message_rows(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    epoch: EpochId,
) -> Vec<MessageRecord> {
    let mut rows = storage.list_messages(group_id, epoch).unwrap();
    rows.sort_by(|a, b| a.id.as_slice().cmp(b.id.as_slice()));
    rows
}

fn current_client(
    id: &[u8],
    storage: SqliteAccountStorage,
    clock: &ManualConvergenceClock,
) -> cgka_engine::Engine<SqliteAccountStorage> {
    EngineBuilder::new(storage)
        .identity(pad32(id))
        .account_identity_proof_signer(proof_signer(id))
        .peeler(Box::new(MockPeeler))
        .convergence_clock(Arc::new(clock.clone()))
        .build()
        .unwrap()
}

fn evolution(result: SendResult) -> (TransportMessage, cgka_traits::PendingStateRef) {
    match result {
        SendResult::GroupEvolution {
            msg,
            pending,
            welcomes,
        } => {
            assert!(welcomes.is_empty());
            (msg, pending)
        }
        other => panic!("expected a real staged evolution: {other:?}"),
    }
}

#[test]
fn active_rival_rearms_disband_then_terminal_retry_keeps_authenticated_roster() {
    use cgka_traits::engine::{GroupEvent, GroupStateChange};
    use sha2::{Digest, Sha256};
    // Two fixed genuine accounts; the smaller committer wins the privileged tie.
    let labels: [&[u8]; 2] = [b"disband-rival-one", b"disband-rival-two"];
    let (requester, rival) = if pad32(labels[0]) > pad32(labels[1]) {
        (labels[0], labels[1])
    } else {
        (labels[1], labels[0])
    };
    let clock = ManualConvergenceClock::new(1_000, 10_000);
    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("terminal.sqlite3");
    let key = storage_sqlite::SqlCipherKey::raw([52; 32]);
    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let mut alice = current_client(requester, storage.clone(), &clock);
    let mut bob = current_client(
        rival,
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        &clock,
    );
    let mut sibling = current_client(
        requester,
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        &clock,
    );
    assert!(bob.self_id().as_slice() < alice.self_id().as_slice());
    let (gid, created) = alice
        .create_group(CreateGroupRequest {
            name: "active rival".into(),
            description: String::new(),
            members: vec![bob.fresh_key_package().unwrap()],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![bob.self_id()],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("founding create")
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    join_raw(&mut bob, welcomes.remove(0)).unwrap();
    // A real second leaf of the requester's account makes roster dedup observable.
    let SendResult::GroupEvolution {
        msg,
        pending,
        welcomes,
    } = alice
        .send(SendIntent::Invite {
            group_id: gid.clone(),
            key_packages: vec![sibling.fresh_key_package().unwrap()],
            initial_admins: vec![],
        })
        .unwrap()
    else {
        panic!("real sibling invite")
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    alice.confirm_published(pending).unwrap();
    join_raw(&mut sibling, welcomes.remove(0)).unwrap();
    bob.ingest(msg).unwrap();
    clock.advance_ms(1_000);
    // Explicit clock time, through the same drain: the host entry point's
    // wall-clock slice can expire on a loaded runner before this work lands.
    bob.converge_and_drain_queued_outbound_intents(&gid, clock.now().monotonic_ms)
        .unwrap();
    assert_eq!(alice.members(&gid).unwrap().len(), 3);
    let roster = checked_committed_roster(&alice, &storage, &gid);
    assert_eq!(
        roster.members.ids().len(),
        2,
        "the requester's two leaves are one account"
    );
    let source_epoch = alice.epoch(&gid).unwrap();
    assert_eq!(bob.epoch(&gid).unwrap(), source_epoch);
    let (other_gid, _) = alice
        .create_group(CreateGroupRequest {
            name: "unrelated".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let unrelated = storage.get_group(&other_gid).unwrap();
    let unrelated_maintenance = storage.group_maintenance(&other_gid).unwrap();

    let (active, active_pending) = evolution(
        bob.send(SendIntent::UpdateGroupData {
            group_id: gid.clone(),
            name: Some("active winner".into()),
            description: None,
        })
        .unwrap(),
    );
    bob.confirm_published(active_pending).unwrap();
    let SendResult::DisbandRequested { request } = alice
        .send(SendIntent::Disband {
            group_id: gid.clone(),
        })
        .unwrap()
    else {
        panic!("disband request")
    };
    let prepared = alice
        .converge_and_drain_queued_outbound_intents(&gid, clock.now().monotonic_ms)
        .unwrap();
    let (_, pending) = evolution(
        prepared
            .into_iter()
            .next()
            .expect("first terminal candidate"),
    );
    let old_candidates = storage.list_disband_candidates(&gid).unwrap();
    assert_eq!(old_candidates.len(), 1);
    assert_eq!(old_candidates[0].source_epoch, source_epoch);
    alice.confirm_published(pending).unwrap();
    assert!(matches!(
        alice.ingest(active).unwrap(),
        IngestOutcome::Buffered { .. }
    ));
    clock.advance_ms(1_000);
    alice
        .converge_stored_openmls_messages_at(&gid, 3_000)
        .unwrap();
    assert_eq!(storage.get_group(&gid).unwrap().name, "active winner");
    assert!(storage.disband_tombstone(&gid).unwrap().is_none());
    assert_eq!(
        checked_committed_roster(&alice, &storage, &gid),
        roster,
        "neither the confirmed disband nor the rewind past it changed the committed roster"
    );
    assert!(
        storage.list_disband_candidates(&gid).unwrap().is_empty(),
        "losing terminal evidence is stale"
    );
    assert_eq!(
        alice.disband_request(&gid).unwrap(),
        Some(request),
        "irreversible request resets its epoch-bound preparation"
    );
    assert!(alice.drain_pending_convergence_groups().contains(&gid));
    let winner_epoch = alice.epoch(&gid).unwrap();
    assert_eq!(winner_epoch, EpochId(source_epoch.0 + 1));
    alice.drain_events();
    let prepared = alice
        .converge_and_drain_queued_outbound_intents(&gid, clock.now().monotonic_ms)
        .unwrap();
    assert_eq!(prepared.len(), 1);
    let (terminal, pending) = evolution(prepared.into_iter().next().unwrap());
    let candidates = storage.list_disband_candidates(&gid).unwrap();
    assert_eq!(candidates.len(), 1);
    let candidate = &candidates[0];
    assert_eq!(candidate.source_epoch, winner_epoch);
    assert_eq!(candidate.actor, alice.self_id());
    assert_eq!(candidate.commit_id, terminal.id);
    assert_eq!(
        candidate.commit_digest,
        <[u8; 32]>::from(Sha256::digest(&terminal.payload))
    );
    assert_eq!(
        candidate.content_commit_id.as_slice(),
        candidate.commit_digest
    );
    assert!(candidate.local_was_committer_leaf);
    let mut former_accounts = candidate
        .former_members
        .iter()
        .map(|member| member.id.clone())
        .collect::<Vec<_>>();
    former_accounts.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
    let mut expected = vec![alice.self_id(), bob.self_id()];
    expected.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
    assert_eq!(
        former_accounts, expected,
        "former roster deduplicates genuine sibling leaves"
    );
    assert!(!storage.list_group_snapshots(&gid).unwrap().is_empty());
    alice.confirm_published(pending).unwrap();
    clock.advance_ms(1_000);
    assert!(
        alice
            .converge_and_drain_queued_outbound_intents(&gid, clock.now().monotonic_ms)
            .unwrap()
            .is_empty()
    );
    // Confirmation schedules the terminal pass; its first advance opens the
    // mandatory collection window, and the next advance settles that window.
    assert!(storage.disband_tombstone(&gid).unwrap().is_none());
    clock.advance_ms(1_000);
    assert!(
        alice
            .converge_and_drain_queued_outbound_intents(&gid, clock.now().monotonic_ms)
            .unwrap()
            .is_empty()
    );
    let tombstone = storage
        .disband_tombstone(&gid)
        .unwrap()
        .expect("selected terminal evidence");
    assert_eq!(tombstone.epoch, EpochId(winner_epoch.0 + 1));
    assert_eq!(tombstone.actor, candidate.actor);
    assert_eq!(tombstone.commit_digest, candidate.commit_digest);
    assert_eq!(tombstone.origin_commit_id, Some(terminal.id.clone()));
    assert_eq!(tombstone.former_members, candidate.former_members);
    assert!(tombstone.local_was_committer_leaf);
    let settled = storage.committed_roster(&gid).unwrap().unwrap();
    assert_eq!(
        settled.members,
        CommittedMembers::of_members(&tombstone.former_members),
        "a disbanded group's committed roster is its former members"
    );
    assert_eq!(settled.members, roster.members);
    let events = alice.drain_events();
    let changes = events
        .iter()
        .filter_map(|event| match event {
            GroupEvent::GroupStateChanged {
                group_id,
                epoch,
                actor,
                change,
                origin_commit_id,
                ..
            } if group_id == &gid => Some((epoch, actor, change, origin_commit_id)),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        changes,
        vec![(
            &tombstone.epoch,
            &Some(alice.self_id()),
            &GroupStateChange::GroupDisbanded,
            &Some(terminal.id.clone())
        )],
        "disband is one terminal activity, without invented member/admin departures"
    );
    assert!(storage.disband_request(&gid).unwrap().is_none());
    assert!(storage.list_disband_candidates(&gid).unwrap().is_empty());
    assert!(
        storage.list_group_snapshots(&gid).unwrap().is_empty(),
        "terminal settlement retires actual retained anchors"
    );
    assert!(
        storage
            .list_group_evolutions_for_group(&gid)
            .unwrap()
            .is_empty()
    );
    assert!(
        storage
            .list_outbound_fanouts_for_group(&gid)
            .unwrap()
            .is_empty()
    );
    assert!(alice.disbanding_support_blockers(&gid).unwrap().is_empty());
    assert!(
        openmls::group::MlsGroup::load(
            storage.mls_storage(),
            &openmls::group::GroupId::from_slice(gid.as_slice())
        )
        .unwrap()
        .is_none()
    );
    assert_eq!(storage.get_group(&other_gid).unwrap(), unrelated);
    assert_eq!(
        storage.group_maintenance(&other_gid).unwrap(),
        unrelated_maintenance
    );
    drop(alice);
    drop(storage);
    let reopened = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    assert_eq!(
        reopened.disband_tombstone(&gid).unwrap(),
        Some(tombstone.clone())
    );
    let mut alice = current_client(requester, reopened.clone(), &clock);
    alice.hydrate_all_stored_groups().unwrap();
    assert!(matches!(
        alice.epoch_state(&gid),
        Some(cgka_traits::EpochState::Disbanded(_))
    ));
    assert_eq!(
        alice
            .group_record(&gid)
            .unwrap()
            .disbanded
            .unwrap()
            .commit_digest,
        tombstone.commit_digest
    );
    assert!(alice.disbanding_support_blockers(&gid).unwrap().is_empty());
    assert_eq!(reopened.get_group(&other_gid).unwrap(), unrelated);
    assert_eq!(
        reopened.committed_roster(&gid).unwrap(),
        Some(settled),
        "hydrating the tombstone finds the roster already settled"
    );
}

/// An own disband's committed roster is the members it ends, read from the
/// tree it is staged on, never from the group record: confirmation leaves the
/// committer alone in the tree, and a record that disagrees with the tree (a
/// set an older release stripped, or a staged commit's projection) reaches
/// neither the roster its confirmation writes nor the candidate and
/// tombstone the settle writes it from.
#[test]
fn own_disband_roster_comes_from_the_tree_it_ends_not_the_record() {
    let clock = ManualConvergenceClock::new(1_000, 10_000);
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut alice = current_client(b"own-disband-roster-alice", storage.clone(), &clock);
    let mut bob = current_client(
        b"own-disband-roster-bob",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        &clock,
    );
    let (gid, created) = alice
        .create_group(CreateGroupRequest {
            name: "own disband roster".into(),
            description: String::new(),
            members: vec![bob.fresh_key_package().unwrap()],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("founding create")
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    join_raw(&mut bob, welcomes.remove(0)).unwrap();
    let joined = checked_committed_roster(&alice, &storage, &gid);
    assert_eq!(joined.members.ids().len(), 2);
    let mut stripped = storage.get_group(&gid).unwrap();
    stripped
        .members
        .retain(|member| member.id == alice.self_id());
    storage.put_group_keeping_roster(&stripped).unwrap();

    alice
        .send(SendIntent::Disband {
            group_id: gid.clone(),
        })
        .unwrap();
    let prepared = alice
        .converge_and_drain_queued_outbound_intents(&gid, clock.now().monotonic_ms)
        .unwrap();
    let (_, pending) = evolution(prepared.into_iter().next().expect("prepared disband"));
    let candidates = storage.list_disband_candidates(&gid).unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(
        CommittedMembers::of_members(&candidates[0].former_members),
        joined.members,
        "the candidate holds the members the disband ends"
    );
    alice.confirm_published(pending).unwrap();
    assert!(storage.disband_tombstone(&gid).unwrap().is_none());
    assert_eq!(
        storage.committed_roster(&gid).unwrap().as_ref(),
        Some(&joined),
        "confirmation writes the members the disband ends"
    );

    // Confirmation schedules the terminal pass; its first advance opens the
    // collection window, and the next settles it.
    for _ in 0..2 {
        clock.advance_ms(1_000);
        alice
            .converge_and_drain_queued_outbound_intents(&gid, clock.now().monotonic_ms)
            .unwrap();
    }
    let tombstone = storage
        .disband_tombstone(&gid)
        .unwrap()
        .expect("the disband settles");
    assert_eq!(
        CommittedMembers::of_members(&tombstone.former_members),
        joined.members
    );
    assert_eq!(storage.committed_roster(&gid).unwrap(), Some(joined));
}

/// A canonical apply that rewinds below a confirmed own disband and realizes
/// it again from its checkpoint writes the members the disband ends. The
/// checkpoint holds the committer alone, so they are read from the parent
/// tree before the checkpoint replaces it. Through the engine only a
/// flip-back reorg reaches this, so the test drives the replay API on the
/// stored shape such a reorg leaves: the disband parked behind live state and
/// another roster recorded.
#[test]
fn own_disband_realized_from_its_checkpoint_writes_the_members_it_ends() {
    use cgka_engine::canonicalization::CanonicalizationState;
    use cgka_engine::openmls_projection::{
        apply_openmls_canonicalization_result, canonicalize_stored_openmls_messages,
    };
    let clock = ManualConvergenceClock::new(1_000, 10_000);
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut alice = current_client(b"checkpoint-disband-alice", storage.clone(), &clock);
    let mut bob = current_client(
        b"checkpoint-disband-bob",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        &clock,
    );
    let (gid, created) = alice
        .create_group(CreateGroupRequest {
            name: "checkpoint disband".into(),
            description: String::new(),
            members: vec![bob.fresh_key_package().unwrap()],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("founding create")
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    join_raw(&mut bob, welcomes.remove(0)).unwrap();
    let joined = checked_committed_roster(&alice, &storage, &gid);
    assert_eq!(joined.members.ids().len(), 2);
    let source_epoch = storage.get_group(&gid).unwrap().epoch.0;

    alice
        .send(SendIntent::Disband {
            group_id: gid.clone(),
        })
        .unwrap();
    let prepared = alice
        .converge_and_drain_queued_outbound_intents(&gid, clock.now().monotonic_ms)
        .unwrap();
    let (disband, pending) = evolution(prepared.into_iter().next().expect("prepared disband"));
    alice.confirm_published(pending).unwrap();
    assert_eq!(storage.get_group(&gid).unwrap().epoch.0, source_epoch + 1);

    let mut record = storage.get_message(&disband.id).unwrap();
    record.state = MessageState::ConvergenceDeferred;
    storage.put_message(&record).unwrap();
    let other = CommittedMembers::from_ids([
        alice.self_id(),
        MemberId::new(pad32(b"checkpoint-disband-stranger")),
    ]);
    assert_ne!(other, joined.members);
    storage.put_committed_roster(&gid, &other).unwrap();

    let policy = CanonicalizationPolicy::default();
    let selection = canonicalize_stored_openmls_messages(
        &storage,
        &gid,
        CanonicalizationState {
            current_tip_epoch: source_epoch + 1,
            retained_anchor_epoch: 0,
            last_convergence_relevant_input_ms: 0,
            seen_message_ids: std::collections::BTreeSet::new(),
        },
        Vec::new(),
        policy.clone(),
        u64::MAX,
    )
    .expect("the parked disband is selected");
    assert_eq!(
        selection.accepted_commits,
        vec![hex::encode(disband.id.as_slice())],
        "the apply starts below the live tip, at the disband"
    );
    apply_openmls_canonicalization_result(
        &storage,
        &gid,
        &selection,
        policy.convergence.max_rewind_commits,
        Timestamp(1),
    )
    .expect("the disband is realized from its checkpoint");

    let group = storage.get_group(&gid).unwrap();
    assert_eq!(group.epoch.0, source_epoch + 1);
    assert_eq!(
        group.members.iter().map(|m| &m.id).collect::<Vec<_>>(),
        vec![&alice.self_id()],
        "the checkpoint holds the committer alone"
    );
    assert_eq!(
        storage
            .committed_roster(&gid)
            .unwrap()
            .map(|roster| roster.members),
        Some(joined.members),
        "the roster holds the members the disband ends"
    );
}

#[test]
fn demoted_disband_request_fails_durably_and_is_acknowledged_once() {
    use cgka_traits::app_components::{
        AppComponentData, GROUP_ADMIN_POLICY_COMPONENT_ID, encode_quic_varint,
    };
    use cgka_traits::storage::DisbandFailureReason;
    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("demotion.sqlite3");
    let key = storage_sqlite::SqlCipherKey::raw([41; 32]);
    let clock = ManualConvergenceClock::new(1_000, 10_000);
    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let mut alice = current_client(b"demoted-alice", storage.clone(), &clock);
    let mut bob = current_client(
        b"demoting-bob",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        &clock,
    );
    let (gid, created) = alice
        .create_group(CreateGroupRequest {
            name: "demotion".into(),
            description: String::new(),
            members: vec![bob.fresh_key_package().unwrap()],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![bob.self_id().clone()],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("founding create")
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    join_raw(&mut bob, welcomes.remove(0)).unwrap();
    assert!(!alice.acknowledge_disband_failure(&gid).unwrap());
    // A real co-admin's signed policy change removes authority, not membership.
    let mut admins = Vec::new();
    encode_quic_varint(bob.self_id().as_slice().len() as u64, &mut admins).unwrap();
    admins.extend_from_slice(bob.self_id().as_slice());
    let (demotion, pending) = evolution(
        bob.send(SendIntent::UpdateAppComponents {
            group_id: gid.clone(),
            updates: vec![AppComponentData {
                component_id: GROUP_ADMIN_POLICY_COMPONENT_ID,
                data: admins,
            }],
        })
        .unwrap(),
    );
    bob.confirm_published(pending).unwrap();
    assert!(matches!(
        alice
            .send(SendIntent::Disband {
                group_id: gid.clone()
            })
            .unwrap(),
        SendResult::DisbandRequested { .. }
    ));
    assert!(!alice.acknowledge_disband_failure(&gid).unwrap());
    alice.ingest(demotion).unwrap();
    clock.advance_ms(1_000);
    // Drive the quantum at the clock's explicit time: the host entry point's
    // wall-clock slice can expire on a loaded runner before convergence
    // settles, returning before disband preparation records the failure.
    assert!(
        alice
            .converge_and_drain_queued_outbound_intents(&gid, 2_000)
            .unwrap()
            .is_empty()
    );
    let failed = alice.disband_request(&gid).unwrap().unwrap();
    assert_eq!(
        failed.status,
        DisbandRequestStatus::Failed(DisbandFailureReason::NoLongerAdmin)
    );
    assert_eq!(failed.last_prepared_epoch, None);
    assert!(
        alice
            .members(&gid)
            .unwrap()
            .iter()
            .any(|member| member.id == alice.self_id())
    );
    assert_eq!(
        alice.admin_pubkeys(&gid).unwrap(),
        vec![<[u8; 32]>::try_from(bob.self_id().as_slice()).unwrap()]
    );
    assert!(!alice.disbanding_in_progress(&gid).unwrap());
    assert!(alice.epoch_state(&gid).unwrap().is_stable());
    assert!(stored_mls_group(&storage, &gid).pending_commit().is_none());
    assert!(storage.list_disband_candidates(&gid).unwrap().is_empty());
    assert!(
        storage
            .list_group_evolutions_for_group(&gid)
            .unwrap()
            .is_empty()
    );
    drop(alice);
    drop(storage);

    let reopened = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let mut alice = current_client(b"demoted-alice", reopened.clone(), &clock);
    alice.hydrate_all_stored_groups().unwrap();
    assert_eq!(alice.disband_request(&gid).unwrap(), Some(failed));
    assert!(alice.advance_convergence(&gid).unwrap().is_empty());
    assert!(alice.acknowledge_disband_failure(&gid).unwrap());
    assert_eq!(alice.disband_request(&gid).unwrap(), None);
    assert_eq!(reopened.disband_request(&gid).unwrap(), None);
    assert!(!alice.acknowledge_disband_failure(&gid).unwrap());
    let SendResult::ApplicationMessage { msg, .. } = alice
        .send(SendIntent::AppMessage {
            group_id: gid.clone(),
            payload: app_payload_for(&alice, "still a member"),
            expected_epoch: None,
            only_to_members: None,
        })
        .unwrap()
    else {
        panic!("demotion leaves ordinary member sends usable")
    };
    assert!(matches!(bob.ingest(msg).unwrap(), IngestOutcome::Processed));
}

#[test]
fn disband_request_takes_precedence_over_an_active_leave() {
    let clock = ManualConvergenceClock::new(1_000, 10_000);
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut alice = current_client(b"leaving-disband", storage.clone(), &clock);
    let mut bob = current_client(
        b"remaining-admin",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        &clock,
    );
    let (gid, created) = alice
        .create_group(CreateGroupRequest {
            name: "two admins".into(),
            description: String::new(),
            members: vec![bob.fresh_key_package().unwrap()],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![bob.self_id()],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("founding create")
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    join_raw(&mut bob, welcomes.remove(0)).unwrap();

    let app = SendIntent::AppMessage {
        group_id: gid.clone(),
        payload: app_payload_for(&alice, "refuse while departing"),
        expected_epoch: None,
        only_to_members: None,
    };
    let SendResult::LeaveRequested { request: leave } = alice
        .send(SendIntent::StepDownAndLeave {
            group_id: gid.clone(),
        })
        .unwrap()
    else {
        panic!("admin leave must record a request")
    };
    assert!(matches!(
        alice.send(app.clone()),
        Err(EngineError::InvalidTransition(transition)) if transition.from == "Leaving"
    ));
    assert!(
        storage
            .list_queued_outbound_intents(&gid)
            .unwrap()
            .is_empty()
    );

    assert!(matches!(
        alice.send(SendIntent::Disband {
            group_id: gid.clone(),
        }),
        Ok(SendResult::DisbandRequested { .. })
    ));
    assert_eq!(storage.leave_request(&gid).unwrap(), Some(leave));
    assert!(matches!(
        alice.send(app),
        Err(EngineError::InvalidTransition(transition)) if transition.from == "Disbanding"
    ));
    assert!(
        storage
            .list_queued_outbound_intents(&gid)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn disband_request_preserves_a_held_publish_and_retires_queued_plaintext() {
    for confirm in [false, true] {
        let clock = ManualConvergenceClock::new(1_000, 10_000);
        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let mut alice = current_client(b"held-disband", storage.clone(), &clock);
        let (gid, created) = alice
            .create_group(CreateGroupRequest {
                name: "held".into(),
                description: String::new(),
                members: vec![],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .unwrap();
        assert!(matches!(created, SendResult::FoundingGroupCreated { .. }));
        let (_, pending) = evolution(
            alice
                .send(SendIntent::SelfUpdate {
                    group_id: gid.clone(),
                })
                .unwrap(),
        );
        let held = storage.list_group_evolutions_for_group(&gid).unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].phase, GroupEvolutionPhase::Prepared);
        assert!(matches!(
            alice
                .send(SendIntent::AppMessage {
                    group_id: gid.clone(),
                    payload: app_payload_for(&alice, "retire me"),
                    expected_epoch: None,
                    only_to_members: None
                })
                .unwrap(),
            SendResult::Queued { .. }
        ));
        assert_eq!(storage.list_queued_outbound_intents(&gid).unwrap().len(), 1);
        assert!(!alice.acknowledge_disband_failure(&gid).unwrap());
        let SendResult::DisbandRequested { request } = alice
            .send(SendIntent::Disband {
                group_id: gid.clone(),
            })
            .unwrap()
        else {
            panic!("request only")
        };
        assert_eq!(request.status, DisbandRequestStatus::Pending);
        assert_eq!(request.last_prepared_epoch, None);
        assert_eq!(alice.disband_request(&gid).unwrap(), Some(request.clone()));
        assert_eq!(
            alice
                .send(SendIntent::Disband {
                    group_id: gid.clone()
                })
                .unwrap(),
            SendResult::DisbandRequested {
                request: request.clone()
            }
        );
        assert!(!alice.acknowledge_disband_failure(&gid).unwrap());
        assert!(alice.disbanding_in_progress(&gid).unwrap());
        assert!(
            storage
                .list_queued_outbound_intents(&gid)
                .unwrap()
                .is_empty(),
            "disband retires retained plaintext immediately"
        );
        assert_eq!(
            storage.list_group_evolutions_for_group(&gid).unwrap(),
            held,
            "the existing publish remains durable"
        );
        assert!(stored_mls_group(&storage, &gid).pending_commit().is_some());
        assert!(alice.advance_convergence(&gid).unwrap().is_empty());
        assert!(storage.list_disband_candidates(&gid).unwrap().is_empty());
        assert!(
            matches!(alice.send(SendIntent::AppMessage { group_id: gid.clone(), payload: app_payload_for(&alice, "gated"), expected_epoch: None, only_to_members: None }), Err(EngineError::InvalidTransition(ref transition)) if transition.from == "Disbanding")
        );
        if confirm {
            alice.confirm_published(pending).unwrap();
        } else {
            alice.publish_failed(pending).unwrap();
        }
        let source_epoch = stored_mls_group(&storage, &gid).epoch().as_u64();
        let prepared = alice.advance_convergence(&gid).unwrap();
        assert!(
            matches!(prepared.as_slice(), [SendResult::GroupEvolution { .. }]),
            "request prepares only after the held outcome: {prepared:?}"
        );
        let candidates = storage.list_disband_candidates(&gid).unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].source_epoch, EpochId(source_epoch));
        let (_, pending) = evolution(prepared.into_iter().next().unwrap());
        alice.publish_failed(pending).unwrap();
    }
}

struct FailFirstGroupWrapPeeler {
    inner: MockPeeler,
    remaining_failures: AtomicUsize,
}

impl FailFirstGroupWrapPeeler {
    fn new() -> Self {
        Self {
            inner: MockPeeler,
            remaining_failures: AtomicUsize::new(1),
        }
    }
}

impl TransportPeeler for MockPeeler {
    fn peel_group_message(
        &self,
        msg: &cgka_traits::peeler::PreparedGroupMessage<'_>,
        _ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        Ok(PeeledMessage {
            id: msg.message.id.clone(),
            group_id: None,
            sender: None,
            content: PeeledContent::MlsMessage {
                bytes: msg.message.payload.clone(),
            },
            origin: msg.message.clone(),
        })
    }

    fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        _ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        Ok(TransportMessage {
            id: hash_id(&payload.ciphertext),
            payload: payload.ciphertext.clone(),
            timestamp: Timestamp(0),
            causal_deps: vec![],
            source: TransportSource("mock".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: vec![],
            },
        })
    }
}

impl TransportPeeler for FailFirstGroupWrapPeeler {
    fn prepare_group_message<'a>(
        &self,
        msg: &'a TransportMessage,
    ) -> Result<cgka_traits::peeler::PreparedGroupMessage<'a>, PeelerError> {
        self.inner.prepare_group_message(msg)
    }

    fn peel_group_message(
        &self,
        msg: &cgka_traits::peeler::PreparedGroupMessage<'_>,
        ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        self.inner.peel_group_message(msg, ctx)
    }

    fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        if self
            .remaining_failures
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                remaining.checked_sub(1)
            })
            .is_ok()
        {
            return Err(PeelerError::WrapFailed(
                "injected group-wrap failure".into(),
            ));
        }
        self.inner.wrap_group_message(payload, ctx)
    }
}

fn registry_with_reactions() -> FeatureRegistry {
    let mut r = FeatureRegistry::new();
    r.register(
        Feature("self-remove"),
        CapabilityRequirement {
            requires: Capability::Proposal(10),
            level: RequirementLevel::Required,
            description: "MIP-03",
        },
    );
    r.register(
        Feature("reactions"),
        CapabilityRequirement {
            requires: Capability::Proposal(0xF210),
            level: RequirementLevel::Optional,
            description: "test-only",
        },
    );
    r
}

fn build(id: &[u8]) -> Engine<SqliteAccountStorage> {
    build_with_peeler(id, Box::new(MockPeeler))
}

fn build_with_clock(id: &[u8], clock: ManualConvergenceClock) -> Engine<SqliteAccountStorage> {
    EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
        .legacy_compatibility_profile()
        .identity(pad32(id))
        .account_identity_proof_signer(proof_signer(id))
        .feature_registry(registry_with_reactions())
        .peeler(Box::new(MockPeeler))
        .convergence_clock(Arc::new(clock))
        .build()
        .unwrap()
}

fn build_with_peeler(id: &[u8], peeler: Box<dyn TransportPeeler>) -> Engine<SqliteAccountStorage> {
    EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
        .legacy_compatibility_profile()
        .identity(pad32(id))
        .account_identity_proof_signer(proof_signer(id))
        .feature_registry(registry_with_reactions())
        .peeler(peeler)
        .build()
        .unwrap()
}

fn build_engine_with_storage(
    id: &[u8],
    storage: SqliteAccountStorage,
) -> cgka_engine::Engine<SqliteAccountStorage> {
    EngineBuilder::new(storage)
        .legacy_compatibility_profile()
        .identity(pad32(id))
        .account_identity_proof_signer(proof_signer(id))
        .feature_registry(registry_with_reactions())
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap()
}

fn retained_anchor_snapshot_names(
    storage: &SqliteAccountStorage,
    gid: &cgka_traits::types::GroupId,
) -> Vec<String> {
    let mut names = storage
        .list_group_snapshots(gid)
        .unwrap()
        .into_iter()
        .filter(|name| name.starts_with("openmls-retained-anchor-"))
        .collect::<Vec<_>>();
    names.sort();
    names
}

#[test]
fn self_update_is_staged_and_retains_the_exact_transport_message() {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut alice = build_engine_with_storage(b"alice", storage.clone());
    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "self-update".into(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .unwrap();
    if let SendResult::GroupCreated { pending, .. } = created {
        alice.confirm_published(pending).unwrap();
    }

    let source = stored_mls_group(&storage, &group_id);
    let source_epoch = source.epoch();
    assert!(source.pending_commit().is_none());
    let result = alice
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .unwrap();
    let (message, pending) = match result {
        SendResult::GroupEvolution {
            msg,
            pending,
            welcomes,
        } => {
            assert!(welcomes.is_empty());
            (msg, pending)
        }
        other => panic!("expected self-update evolution, got {other:?}"),
    };

    let record = storage.get_message(&message.id).unwrap();
    let payload = StoredMessagePayload::decode(&record.payload).unwrap();
    assert_eq!(payload.as_exact_transport(), Some(&message));
    assert!(payload.as_openmls_wire().is_some());
    let evolutions = storage.list_group_evolutions().unwrap();
    assert_eq!(evolutions.len(), 1);
    assert_eq!(evolutions[0].signed_message_id.as_ref(), Some(&message.id));
    assert_eq!(evolutions[0].phase, GroupEvolutionPhase::Prepared);
    let staged = stored_mls_group(&storage, &group_id);
    assert_eq!(
        staged.epoch(),
        source_epoch,
        "staging must not merge the commit"
    );
    assert!(staged.pending_commit().is_some());

    alice.confirm_published(pending).unwrap();
    assert_eq!(alice.epoch(&group_id).unwrap(), EpochId(1));
    assert_eq!(
        storage.list_group_evolutions().unwrap()[0].phase,
        GroupEvolutionPhase::Confirmed
    );
}

#[test]
fn send_gate_filters_stored_rows() {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let message_rows = Arc::new(AtomicUsize::new(0));
    let mut alice = EngineBuilder::new(FaultStorage {
        inner: storage.clone(),
        message_rows: message_rows.clone(),
        fault: ProcessedFault::default(),
        lifecycle_fault: ProcessedFault::default(),
        disband_request_fault: ProcessedFault::default(),
        queued_intent_list_fault: ProcessedFault::default(),
        confirmation_fault: ConfirmationFault::default(),
    })
    .legacy_compatibility_profile()
    .identity(pad32(b"alice"))
    .account_identity_proof_signer(proof_signer(b"alice"))
    .peeler(Box::new(MockPeeler))
    .build()
    .unwrap();
    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "send gate".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    if let SendResult::GroupCreated { pending, .. } = created {
        alice.confirm_published(pending).unwrap();
    }
    let SendResult::GroupEvolution { msg, pending, .. } = alice
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .unwrap()
    else {
        panic!("expected self-update commit");
    };
    alice.confirm_published(pending).unwrap();
    let mut record = storage.get_message(&msg.id).unwrap();
    for existing in storage.list_messages(&group_id, EpochId(0)).unwrap() {
        storage.delete_message(&existing.id).unwrap();
    }
    let states = [
        MessageState::Sent,
        MessageState::Created,
        MessageState::Retryable,
        MessageState::ConvergenceDeferred,
        MessageState::Processed,
    ];
    for (index, state) in states.into_iter().enumerate() {
        record.id = MessageId::new(format!("gate-{index}").into_bytes());
        record.state = state;
        storage.put_message(&record).unwrap();
    }
    // Processed rows remain necessary fork context; unrelated states do not.
    for index in 0..1_000 {
        for state in [
            MessageState::Processed,
            MessageState::Failed,
            MessageState::EpochInvalidated,
            MessageState::PeelDeferred,
        ] {
            record.id = MessageId::new(format!("history-{state:?}-{index}").into_bytes());
            record.state = state;
            storage.put_message(&record).unwrap();
        }
    }
    assert_eq!(
        storage.list_messages(&group_id, EpochId(0)).unwrap().len(),
        4_005
    );
    message_rows.store(0, Ordering::SeqCst);
    assert!(alice.has_pending_convergence_inputs(&group_id).unwrap());
    assert_eq!(message_rows.load(Ordering::SeqCst), 1_005);

    for index in [1, 2] {
        storage
            .delete_message(&MessageId::new(format!("gate-{index}").into_bytes()))
            .unwrap();
    }
    message_rows.store(0, Ordering::SeqCst);
    assert!(!alice.has_pending_convergence_inputs(&group_id).unwrap());
    assert_eq!(message_rows.load(Ordering::SeqCst), 0);
}

#[test]
fn current_group_creation_persists_automatic_maintenance_enrollment() {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut alice = EngineBuilder::new(storage.clone())
        .identity(pad32(b"current-alice"))
        .account_identity_proof_signer(proof_signer(b"current-alice"))
        .feature_registry(registry_with_reactions())
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();

    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "current-maintenance".into(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .unwrap();
    if let SendResult::GroupCreated { pending, .. } = created {
        alice.confirm_published(pending).unwrap();
    }

    let state = storage
        .group_maintenance(&group_id)
        .unwrap()
        .expect("current group creation must enroll maintenance");
    assert!(state.periodic_enrolled);
    assert!(state.enrolled_at.is_some());
    assert!(state.last_own_leaf_rotation_at.is_some());
}

#[test]
fn self_update_restart_republishes_the_identical_transport_message() {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut alice = build_engine_with_storage(b"alice", storage.clone());
    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "self-update-restart".into(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .unwrap();
    if let SendResult::GroupCreated { pending, .. } = created {
        alice.confirm_published(pending).unwrap();
    }

    let prepared = alice
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .unwrap();
    let original = match prepared {
        SendResult::GroupEvolution { msg, .. } => msg,
        other => panic!("expected self-update evolution, got {other:?}"),
    };
    drop(alice);

    let mut restarted = build_engine_with_storage(b"alice", storage);
    restarted.hydrate_all_stored_groups().unwrap();
    let recovered = restarted.drain_auto_publish();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].msg, original);
    assert_eq!(recovered[0].msg.id, original.id);

    restarted.confirm_published(recovered[0].pending).unwrap();
    assert_eq!(restarted.epoch(&group_id).unwrap(), EpochId(1));
}

// ── 1. Invite + publish_failed → projected member rolls back ───────────────

#[test]
fn invite_publish_failed_rolls_back_projected_member_set() {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut alice = build_engine_with_storage(b"alice", storage.clone());
    let mut bob = build(b"bob");
    let mut carol = build(b"carol");

    let bob_kp = bob.fresh_key_package().unwrap();
    let (gid, create) = alice
        .create_group(CreateGroupRequest {
            name: "g".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let pending = match create {
        SendResult::GroupCreated { pending, .. } => pending,
        _ => unreachable!(),
    };
    // The staged create projects bob into the record; the committed roster
    // holds alice alone until the create's commit merges.
    let solo = checked_committed_roster(&alice, &storage, &gid);
    assert_eq!(solo.members.ids().len(), 1);
    alice.confirm_published(pending).unwrap();
    assert_eq!(alice.members(&gid).unwrap().len(), 2, "alice + bob");
    assert_eq!(alice.epoch(&gid).unwrap().0, 1);
    let created = checked_committed_roster(&alice, &storage, &gid);
    assert_eq!(created.members.ids().len(), 2);
    assert!(created.revision > solo.revision);

    // Invite carol — projection puts her in the member list immediately.
    let carol_kp = carol.fresh_key_package().unwrap();
    let invite = alice
        .send(SendIntent::Invite {
            group_id: gid.clone(),
            key_packages: vec![carol_kp],
            initial_admins: vec![],
        })
        .unwrap();
    let (inv_pending, invite_commit_id, failed_welcome) = match invite {
        SendResult::GroupEvolution {
            msg,
            pending,
            welcomes,
        } => (
            pending,
            msg.id,
            seal_and_bind(&mut alice, &welcomes)
                .into_iter()
                .next()
                .expect("invite produces a Welcome"),
        ),
        _ => panic!("expected GroupEvolution"),
    };
    let failed_welcome_id = failed_welcome.id.clone();
    let staged = storage.get_message(&failed_welcome_id).unwrap();
    let staged_payload = StoredMessagePayload::decode(&staged.payload).unwrap();
    assert_eq!(
        staged_payload
            .as_staged_invite_welcome()
            .map(|(_, origin_commit_id)| origin_commit_id),
        Some(&invite_commit_id)
    );
    assert!(
        matches!(alice.stored_sent_welcome(&failed_welcome_id), Err(EngineError::Backend(ref reason)) if reason == "stored message is not an outbound Welcome transport record"),
        "a staged invite Welcome must not be deliverable before commit confirmation"
    );
    assert_eq!(
        alice.members(&gid).unwrap().len(),
        3,
        "carol projected into member list pre-confirm"
    );
    // EpochState reports the projected new epoch.
    assert_eq!(alice.epoch(&gid).unwrap().0, 2);
    assert_eq!(
        checked_committed_roster(&alice, &storage, &gid),
        created,
        "staging never reaches the committed roster"
    );

    // Transport publish "fails" — engine rolls back.
    alice.publish_failed(inv_pending).unwrap();
    let retired = storage.get_message(&failed_welcome_id).unwrap();
    assert_eq!(retired.state, MessageState::Failed);
    assert!(
        StoredMessagePayload::decode(&retired.payload)
            .unwrap()
            .as_outbound_welcome()
            .is_some(),
        "rolled-back Welcome remains tracked but is no longer deliverable"
    );
    assert!(
        alice
            .outstanding_sent_welcomes()
            .unwrap()
            .iter()
            .all(|(_, welcome)| welcome.id != failed_welcome_id),
        "rolled-back invite must not expose its Welcome as a delivery obligation"
    );

    // Alice is back at epoch 1 with just alice + bob.
    assert_eq!(alice.epoch(&gid).unwrap().0, 1);
    let members = alice.members(&gid).unwrap();
    assert_eq!(members.len(), 2, "carol dropped on rollback: {members:?}");
    assert_eq!(
        checked_committed_roster(&alice, &storage, &gid),
        created,
        "a failed publish leaves the committed roster and its revision"
    );

    // Capture a second authentic failed attempt for the historical raw-format
    // fixture. Neither fixture invents ids, origins or transport bytes.
    let SendResult::GroupEvolution {
        pending, welcomes, ..
    } = alice
        .send(SendIntent::Invite {
            group_id: gid.clone(),
            key_packages: vec![carol.fresh_key_package().unwrap()],
            initial_admins: vec![],
        })
        .unwrap()
    else {
        panic!("historical invite attempt")
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    let historical_welcome = welcomes.remove(0);
    let historical_row = storage.get_message(&historical_welcome.id).unwrap();
    alice.publish_failed(pending).unwrap();
    assert_eq!(alice.members(&gid).unwrap().len(), 2);

    // Group is immediately re-usable for a fresh invite.
    let carol_kp2 = carol.fresh_key_package().unwrap();
    let retry = alice
        .send(SendIntent::Invite {
            group_id: gid.clone(),
            key_packages: vec![carol_kp2],
            initial_admins: vec![],
        })
        .expect("post-rollback invite must succeed");
    let (retry_pending, retry_welcome) = match retry {
        SendResult::GroupEvolution {
            pending, welcomes, ..
        } => (
            pending,
            seal_and_bind(&mut alice, &welcomes)
                .into_iter()
                .next()
                .expect("retry produces a Welcome"),
        ),
        _ => panic!("expected GroupEvolution"),
    };
    let retry_welcome_id = retry_welcome.id.clone();
    // Replay authentic artifacts in their historical storage formats at the
    // same source epoch. Only the new attempt's exact origin may be promoted.
    let stale_welcome_id = failed_welcome.id.clone();
    storage.put_message(&staged).unwrap();
    let legacy_stale_welcome_id = historical_welcome.id.clone();
    let mut legacy_row = historical_row;
    legacy_row.payload = StoredMessagePayload::raw_transport(historical_welcome)
        .encode()
        .unwrap();
    storage.put_message(&legacy_row).unwrap();
    alice.confirm_published(retry_pending).unwrap();
    let retained = storage.get_message(&retry_welcome_id).unwrap();
    assert_eq!(retained.state, MessageState::Sent);
    assert!(
        StoredMessagePayload::decode(&retained.payload)
            .unwrap()
            .as_outbound_welcome()
            .is_some(),
        "confirmed invite Welcome must become engine-authoritative"
    );
    assert!(
        alice
            .outstanding_sent_welcomes()
            .unwrap()
            .iter()
            .any(|(_, welcome)| welcome.id == retry_welcome_id),
        "confirmed invite Welcome must be restart-discoverable"
    );
    let stale = storage.get_message(&stale_welcome_id).unwrap();
    assert_eq!(stale.state, MessageState::Failed);
    assert!(
        StoredMessagePayload::decode(&stale.payload)
            .unwrap()
            .as_staged_invite_welcome()
            .is_some(),
        "same-epoch Welcome owned by another commit must remain explicitly staged"
    );
    assert!(
        matches!(alice.stored_sent_welcome(&stale_welcome_id), Err(EngineError::Backend(ref reason)) if reason == "stored message is not an outbound sent record")
    );
    assert_eq!(
        storage.get_message(&legacy_stale_welcome_id).unwrap().state,
        MessageState::Failed,
        "ambiguous legacy Welcome at the source epoch must be retired"
    );
    assert!(
        matches!(alice.stored_sent_welcome(&legacy_stale_welcome_id), Err(EngineError::Backend(ref reason)) if reason == "stored message is not an outbound sent record")
    );
    assert_eq!(alice.epoch(&gid).unwrap().0, 2);
    assert_eq!(alice.members(&gid).unwrap().len(), 3);
    let confirmed = checked_committed_roster(&alice, &storage, &gid);
    assert_eq!(confirmed.members.ids().len(), 3);
    assert!(confirmed.revision > created.revision);
}

#[test]
fn invite_wrap_failure_clears_staged_pending_commit_before_retry() {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut alice = EngineBuilder::new(storage.clone())
        .legacy_compatibility_profile()
        .identity(pad32(b"alice"))
        .account_identity_proof_signer(proof_signer(b"alice"))
        .feature_registry(registry_with_reactions())
        .peeler(Box::new(FailFirstGroupWrapPeeler::new()))
        .build()
        .unwrap();
    let mut bob = build(b"bob");
    let mut carol = build(b"carol");

    let bob_kp = bob.fresh_key_package().unwrap();
    let (gid, create) = alice
        .create_group(CreateGroupRequest {
            name: "g".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let pending = match create {
        SendResult::GroupCreated { pending, .. } => pending,
        _ => unreachable!(),
    };
    alice.confirm_published(pending).unwrap();
    assert_eq!(alice.epoch(&gid).unwrap().0, 1);
    assert_eq!(alice.members(&gid).unwrap().len(), 2);

    let original = storage.get_group(&gid).unwrap();
    let original_rows = sorted_message_rows(&storage, &gid, EpochId(1));
    let carol_kp = carol.fresh_key_package().unwrap();
    let err = alice
        .send(SendIntent::Invite {
            group_id: gid.clone(),
            key_packages: vec![carol_kp],
            initial_admins: vec![],
        })
        .expect_err("first invite should fail at transport wrapping");
    assert!(
        matches!(err, EngineError::Peeler(PeelerError::WrapFailed(ref reason)) if reason == "injected group-wrap failure"),
        "unexpected error: {err:?}"
    );
    assert_eq!(alice.epoch(&gid).unwrap().0, 1);
    assert_eq!(alice.members(&gid).unwrap().len(), 2);

    assert_eq!(storage.get_group(&gid).unwrap(), original);
    assert_eq!(
        sorted_message_rows(&storage, &gid, EpochId(1)),
        original_rows
    );
    let fresh = stored_mls_group(&storage, &gid);
    assert_eq!(fresh.epoch().as_u64(), 1);
    assert!(
        fresh.pending_commit().is_none(),
        "wrap refusal leaves no orphan pending MLS commit"
    );
    assert!(alice.epoch_state(&gid).unwrap().is_stable());
    let carol_kp2 = carol.fresh_key_package().unwrap();
    let retry = alice
        .send(SendIntent::Invite {
            group_id: gid.clone(),
            key_packages: vec![carol_kp2],
            initial_admins: vec![],
        })
        .expect("retry after wrap failure must not hit orphaned OpenMLS PendingCommit");
    let retry_pending = match retry {
        SendResult::GroupEvolution { pending, .. } => pending,
        _ => panic!("expected GroupEvolution"),
    };
    alice.confirm_published(retry_pending).unwrap();
    assert_eq!(alice.epoch(&gid).unwrap().0, 2);
    assert_eq!(alice.members(&gid).unwrap().len(), 3);
}

// ── Retained-anchor snapshots prune to the rewind horizon ──────────────────
//
// Every confirm retains a source-epoch anchor (`openmls-retained-anchor-N`)
// so a later same-epoch rival can be admitted into distributed convergence.
// The retained set must stay bounded by `max_rewind_commits`, or every
// confirmed commit would grow storage by a full group-state copy forever.

#[cfg(feature = "test-policy-overrides")]
#[test]
fn confirmed_commits_prune_retained_anchor_snapshots_to_rewind_horizon() {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut alice = build_engine_with_storage(b"alice", storage.clone());
    let mut bob = build(b"bob");

    let bob_kp = bob.fresh_key_package().unwrap();
    let (gid, create) = alice
        .create_group(CreateGroupRequest {
            name: "g".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let pending = match create {
        SendResult::GroupCreated { pending, .. } => pending,
        _ => unreachable!(),
    };
    alice.confirm_published(pending).unwrap();

    let policy = CanonicalizationPolicy {
        convergence: ConvergencePolicy {
            max_rewind_commits: 1,
            ..ConvergencePolicy::default()
        },
        ..CanonicalizationPolicy::default()
    };
    alice.set_group_convergence_policy(&gid, policy).unwrap();

    for i in 0..3 {
        let update = alice
            .send(SendIntent::UpdateGroupData {
                group_id: gid.clone(),
                name: Some(format!("g-{i}")),
                description: None,
            })
            .unwrap();
        let pending = match update {
            SendResult::GroupEvolution { pending, .. } => pending,
            _ => panic!("expected GroupEvolution"),
        };
        alice.confirm_published(pending).unwrap();

        let snapshots = retained_anchor_snapshot_names(&storage, &gid);
        assert_eq!(
            snapshots,
            vec![
                format!("openmls-retained-anchor-{}", i + 1),
                format!("openmls-retained-anchor-{}", i + 2)
            ],
            "both required anchors must survive after update {i}"
        );
    }

    assert_eq!(alice.epoch(&gid).unwrap().0, 4);
    let snapshots = retained_anchor_snapshot_names(&storage, &gid);
    assert_eq!(
        snapshots,
        vec!["openmls-retained-anchor-3", "openmls-retained-anchor-4"]
    );
}

// ── 2. Upgrade + publish_failed → required caps roll back ──────────────────

#[test]
fn upgrade_publish_failed_rolls_back_required_capabilities() {
    let mut alice = build(b"alice");
    let mut bob = build(b"bob");

    let bob_kp = bob.fresh_key_package().unwrap();
    let (gid, create) = alice
        .create_group(CreateGroupRequest {
            name: "g".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let pending = match create {
        SendResult::GroupCreated { pending, .. } => pending,
        _ => unreachable!(),
    };
    alice.confirm_published(pending).unwrap();

    // Reactions is upgradeable (both members support it; not required).
    let upgradeable = alice.upgradeable_capabilities(&gid).unwrap();
    assert!(
        upgradeable.proposals.contains(&0xF210),
        "reactions should be upgradeable: {upgradeable:?}"
    );

    let upgrade = alice.upgrade_group_capabilities(&gid).unwrap();
    let up_pending = match upgrade {
        SendResult::GroupEvolution { pending, .. } => pending,
        _ => panic!("expected GroupEvolution"),
    };

    // Reaction is in EpochState's projected epoch (2). Roll back.
    assert_eq!(alice.epoch(&gid).unwrap().0, 2);
    alice.publish_failed(up_pending).unwrap();

    assert_eq!(alice.epoch(&gid).unwrap().0, 1);
    let still_upgradeable = alice.upgradeable_capabilities(&gid).unwrap();
    assert!(
        still_upgradeable.proposals.contains(&0xF210),
        "reactions should still be upgradeable after rollback: {still_upgradeable:?}"
    );

    // Re-issue the upgrade — must succeed because we're back to Stable.
    let retry = alice.upgrade_group_capabilities(&gid).unwrap();
    let retry_pending = match retry {
        SendResult::GroupEvolution { pending, .. } => pending,
        _ => panic!("expected GroupEvolution"),
    };
    alice.confirm_published(retry_pending).unwrap();
    assert_eq!(alice.epoch(&gid).unwrap().0, 2);
    assert!(
        alice
            .upgradeable_capabilities(&gid)
            .unwrap()
            .proposals
            .is_empty(),
        "reactions now Required, no longer upgradeable"
    );
}

// ── 3. Create + publish_failed → group rolls back to solo creator ──────────

#[test]
fn create_publish_failed_drops_invitee_and_keeps_solo_alice() {
    let mut alice = build(b"alice");
    let mut bob = build(b"bob");

    let bob_kp = bob.fresh_key_package().unwrap();
    let (gid, create) = alice
        .create_group(CreateGroupRequest {
            name: "g".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let pending = match create {
        SendResult::GroupCreated { pending, .. } => pending,
        _ => unreachable!(),
    };
    assert_eq!(alice.members(&gid).unwrap().len(), 2, "projected alice+bob");

    alice.publish_failed(pending).unwrap();
    assert_eq!(alice.epoch(&gid).unwrap().0, 0);
    assert_eq!(
        alice.members(&gid).unwrap().len(),
        1,
        "post-rollback alice is solo"
    );

    // Alice can immediately re-invite bob via SendIntent::Invite.
    let bob_kp2 = bob.fresh_key_package().unwrap();
    let invite = alice
        .send(SendIntent::Invite {
            group_id: gid.clone(),
            key_packages: vec![bob_kp2],
            initial_admins: vec![],
        })
        .expect("post-rollback invite must succeed");
    let inv_pending = match invite {
        SendResult::GroupEvolution { pending, .. } => pending,
        _ => panic!("expected GroupEvolution"),
    };
    alice.confirm_published(inv_pending).unwrap();
    assert_eq!(alice.members(&gid).unwrap().len(), 2);
    assert_eq!(alice.epoch(&gid).unwrap().0, 1);
}

// ── 4. Double-confirm + confirm-after-fail → typed UnknownPending ──────────

#[test]
fn double_confirm_and_confirm_after_fail_both_error_unknown_pending() {
    let mut alice = build(b"alice");
    let mut bob = build(b"bob");

    let bob_kp = bob.fresh_key_package().unwrap();
    let (gid, create) = alice
        .create_group(CreateGroupRequest {
            name: "g".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let pending = match create {
        SendResult::GroupCreated { pending, .. } => pending,
        _ => unreachable!(),
    };

    // First confirm: ok.
    alice.confirm_published(pending).unwrap();
    // Second confirm: typed error.
    let err = alice.confirm_published(pending).err().unwrap();
    assert!(matches!(err, EngineError::UnknownPending));

    // Now do an invite + fail it; subsequent confirm on the same ref errors.
    let mut carol = build(b"carol");
    let carol_kp = carol.fresh_key_package().unwrap();
    let invite = alice
        .send(SendIntent::Invite {
            group_id: gid.clone(),
            key_packages: vec![carol_kp],
            initial_admins: vec![],
        })
        .unwrap();
    let inv_pending = match invite {
        SendResult::GroupEvolution { pending, .. } => pending,
        _ => panic!(),
    };
    alice.publish_failed(inv_pending).unwrap();
    let err = alice.confirm_published(inv_pending).err().unwrap();
    assert!(matches!(err, EngineError::UnknownPending));
    let err = alice.publish_failed(inv_pending).err().unwrap();
    assert!(matches!(err, EngineError::UnknownPending));
}

// ── 5. Welcome derived during PendingPublish actually works on receiver ────

/// Critical correctness check: the welcome wrapped under publish-before-
/// apply (without merge) carries the post-stage state, so a recipient who
/// joins via that welcome lands at the projected epoch with the same
/// member set the sender expects post-confirm.
#[test]
fn welcome_wrapped_pre_merge_lands_recipient_at_post_stage_epoch() {
    let mut alice = build(b"alice");
    let mut bob = build(b"bob");

    let bob_kp = bob.fresh_key_package().unwrap();
    let (gid, create) = alice
        .create_group(CreateGroupRequest {
            name: "g".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let (pending, welcomes) = match create {
        SendResult::GroupCreated { pending, welcomes } => (pending, welcomes),
        _ => unreachable!(),
    };

    // Bob joins via the welcome BEFORE alice confirms.
    let welcome = seal_and_bind(&mut alice, &welcomes).remove(0);
    let bob_gid = join_raw(&mut bob, welcome).unwrap();
    assert_eq!(bob_gid, gid);
    assert_eq!(bob.epoch(&gid).unwrap().0, 1);
    assert_eq!(bob.members(&gid).unwrap().len(), 2);

    // Alice confirms after bob has already joined — fully legal.
    alice.confirm_published(pending).unwrap();
    assert_eq!(alice.epoch(&gid).unwrap().0, 1);
}

// ── 5. Transient backend lock during confirm is retry-safe ─────────────────
//
// Regression for the "DB-locked-during-commit leaves fork chances" seam: under
// publish-before-apply, `confirm_published` runs after the commit is already on
// the wire. If a storage write during confirm hits `SQLITE_BUSY`, the confirm
// must roll back as a unit and stay *retryable* — the in-memory state-machine
// transition that consumes the pending entry may not run before the durable
// writes commit. Before the fix, the `Processed` message-state write ran AFTER
// `epoch_manager.confirm_publish` had already consumed the pending slot, so a
// lock there advanced the epoch durably yet made a retry fail with
// `UnknownPending` — a half-applied, unrecoverable confirm.

/// Shared, arm-able fault switch: while armed, the next write that marks a
/// message `Processed` (`update_message_state`, or the `put_message` the
/// confirm path uses to stamp own-commit convergence metadata in the same
/// write) returns `StorageError::Busy` once, then disarms.
#[derive(Clone, Default)]
struct ProcessedFault(Arc<AtomicUsize>);

/// Fail anchor persistence or the first membership read after that anchor,
/// specifically at the newly merged epoch rather than its source snapshot.
#[derive(Clone, Default)]
struct ConfirmationFault {
    epoch: Arc<AtomicUsize>,
    anchor: ProcessedFault,
    membership: ProcessedFault,
    after_anchor: Arc<AtomicUsize>,
    replay: ProcessedFault,
    replay_delay: ProcessedFault,
}

impl ProcessedFault {
    fn arm(&self, times: usize) {
        self.0.store(times, Ordering::SeqCst);
    }

    /// True (consuming one armed count) if this call should fail.
    fn should_fail(&self) -> bool {
        self.0
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                remaining.checked_sub(1)
            })
            .is_ok()
    }
}

/// `SqliteAccountStorage` wrapper that injects a transient `Busy` on the
/// confirm-path `Processed` write. Every other call delegates unchanged.
struct FaultStorage {
    inner: SqliteAccountStorage,
    message_rows: Arc<AtomicUsize>,
    fault: ProcessedFault,
    lifecycle_fault: ProcessedFault,
    disband_request_fault: ProcessedFault,
    queued_intent_list_fault: ProcessedFault,
    confirmation_fault: ConfirmationFault,
}

impl CommittedRosterStorage for FaultStorage {
    fn committed_roster(&self, group_id: &GroupId) -> StorageResult<Option<CommittedRoster>> {
        self.inner.committed_roster(group_id)
    }
    fn committed_roster_revision(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<RosterRevision>> {
        self.inner.committed_roster_revision(group_id)
    }
    fn put_committed_roster(
        &self,
        group_id: &GroupId,
        members: &CommittedMembers,
    ) -> StorageResult<CommittedRosterWrite> {
        self.inner.put_committed_roster(group_id, members)
    }
}

impl GroupStorage for FaultStorage {
    fn invitation_admission(
        &self,
        id: &GroupId,
    ) -> StorageResult<Option<cgka_traits::group::InvitationAdmission>> {
        self.inner.invitation_admission(id)
    }
    fn put_invitation_admission(
        &self,
        id: &GroupId,
        admission: Option<&cgka_traits::group::InvitationAdmission>,
    ) -> StorageResult<()> {
        self.inner.put_invitation_admission(id, admission)
    }
    fn put_group_with_roster(
        &self,
        group: &Group,
        committed: &CommittedMembers,
    ) -> StorageResult<()> {
        self.inner.put_group_with_roster(group, committed)
    }
    fn put_group_keeping_roster(&self, group: &Group) -> StorageResult<()> {
        self.inner.put_group_keeping_roster(group)
    }
    fn get_group(&self, id: &GroupId) -> StorageResult<Group> {
        if self.confirmation_fault.after_anchor.load(Ordering::SeqCst) != 0
            && self.confirmation_fault.membership.should_fail()
        {
            return Err(StorageError::Busy("injected late membership read".into()));
        }
        self.inner.get_group(id)
    }
    fn delete_group(&self, id: &GroupId) -> StorageResult<()> {
        self.inner.delete_group(id)
    }
    fn list_groups(&self) -> StorageResult<Vec<GroupId>> {
        self.inner.list_groups()
    }
    fn list_group_records(&self) -> StorageResult<Vec<Group>> {
        self.inner.list_group_records()
    }
    fn record_group_reinit_lineage(
        &self,
        edge: &cgka_traits::group::GroupReInitLineageEdge,
    ) -> StorageResult<()> {
        self.inner.record_group_reinit_lineage(edge)
    }
    fn reinit_successor(
        &self,
        predecessor_group_id: &GroupId,
    ) -> StorageResult<Option<cgka_traits::group::GroupReInitLineageEdge>> {
        self.inner.reinit_successor(predecessor_group_id)
    }
    fn list_group_reinit_lineage(
        &self,
    ) -> StorageResult<Vec<cgka_traits::group::GroupReInitLineageEdge>> {
        self.inner.list_group_reinit_lineage()
    }
}

impl MessageStorage for FaultStorage {
    fn put_message(&self, record: &MessageRecord) -> StorageResult<()> {
        if record.state == MessageState::Processed && self.fault.should_fail() {
            return Err(StorageError::Busy("injected confirm-path lock".into()));
        }
        self.inner.put_message(record)
    }
    fn get_message(&self, id: &MessageId) -> StorageResult<MessageRecord> {
        self.inner.get_message(id)
    }
    fn delete_message(&self, id: &MessageId) -> StorageResult<()> {
        self.inner.delete_message(id)
    }
    fn update_message_state(&self, id: &MessageId, new_state: MessageState) -> StorageResult<()> {
        if new_state == MessageState::Processed && self.fault.should_fail() {
            return Err(StorageError::Busy("injected confirm-path lock".into()));
        }
        self.inner.update_message_state(id, new_state)
    }
    fn list_messages(
        &self,
        group_id: &GroupId,
        at_or_after_epoch: EpochId,
    ) -> StorageResult<Vec<MessageRecord>> {
        let records = self.inner.list_messages(group_id, at_or_after_epoch)?;
        self.message_rows.fetch_add(records.len(), Ordering::SeqCst);
        Ok(records)
    }
    fn has_messages_in_states(
        &self,
        group_id: &GroupId,
        states: &[MessageState],
        at_or_after_epoch: EpochId,
    ) -> StorageResult<bool> {
        self.inner
            .has_messages_in_states(group_id, states, at_or_after_epoch)
    }
    fn list_messages_in_states(
        &self,
        group_id: &GroupId,
        states: &[MessageState],
        at_or_after_epoch: EpochId,
    ) -> StorageResult<Vec<MessageRecord>> {
        if states
            == [
                MessageState::Created,
                MessageState::Retryable,
                MessageState::PeelDeferred,
            ]
            && self.confirmation_fault.replay.should_fail()
        {
            return Err(StorageError::Busy(
                "injected post-confirm replay read".into(),
            ));
        }
        let records = self
            .inner
            .list_messages_in_states(group_id, states, at_or_after_epoch)?;
        self.message_rows.fetch_add(records.len(), Ordering::SeqCst);
        if states
            == [
                MessageState::Created,
                MessageState::Retryable,
                MessageState::PeelDeferred,
            ]
            && self.confirmation_fault.replay_delay.should_fail()
        {
            // Exceed the public background quantum during preparation, before
            // replay gets the first complete row. The retry must still progress.
            std::thread::sleep(std::time::Duration::from_millis(600));
        }
        Ok(records)
    }
    fn put_pending_application_event(
        &self,
        event: &cgka_traits::engine::GroupEvent,
    ) -> StorageResult<()> {
        self.inner.put_pending_application_event(event)
    }
    fn list_pending_application_events(
        &self,
    ) -> StorageResult<Vec<cgka_traits::engine::GroupEvent>> {
        self.inner.list_pending_application_events()
    }
    fn pending_application_authority_batch(
        &self,
        after: Option<&MessageId>,
        limit: usize,
    ) -> StorageResult<Vec<cgka_traits::app_event::PendingAppMessageAuthority>> {
        self.inner.pending_application_authority_batch(after, limit)
    }

    fn delete_pending_application_events(&self, ids: &[MessageId]) -> StorageResult<()> {
        self.inner.delete_pending_application_events(ids)
    }
    fn put_ingress_dedup_marker(&self, id: &MessageId) -> StorageResult<()> {
        self.inner.put_ingress_dedup_marker(id)
    }
    fn has_ingress_dedup_marker(&self, id: &MessageId) -> StorageResult<bool> {
        self.inner.has_ingress_dedup_marker(id)
    }
    fn put_processed_transport_id(
        &self,
        group_id: &GroupId,
        transport_id: &MessageId,
    ) -> StorageResult<()> {
        self.inner
            .put_processed_transport_id(group_id, transport_id)
    }
    fn has_processed_transport_id(&self, transport_id: &MessageId) -> StorageResult<bool> {
        self.inner.has_processed_transport_id(transport_id)
    }
    fn create_group_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()> {
        self.inner.create_group_snapshot(group_id, name)
    }
    fn create_group_state_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()> {
        let targeted = name
            .strip_prefix("openmls-retained-anchor-")
            .and_then(|epoch| epoch.parse::<usize>().ok())
            == Some(self.confirmation_fault.epoch.load(Ordering::SeqCst));
        if targeted && self.confirmation_fault.anchor.should_fail() {
            return Err(StorageError::Busy(
                "injected post-merge anchor write".into(),
            ));
        }
        self.inner.create_group_state_snapshot(group_id, name)?;
        if targeted {
            self.confirmation_fault
                .after_anchor
                .store(1, Ordering::SeqCst);
        }
        Ok(())
    }
    fn list_group_snapshots(&self, group_id: &GroupId) -> StorageResult<Vec<String>> {
        self.inner.list_group_snapshots(group_id)
    }
    fn rollback_group_to_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()> {
        self.inner.rollback_group_to_snapshot(group_id, name)
    }
    fn release_group_snapshot(&self, group_id: &GroupId, name: &str) -> StorageResult<()> {
        self.inner.release_group_snapshot(group_id, name)
    }
    fn create_group_state_checkpoint(
        &self,
        group_id: &GroupId,
        checkpoint: &GroupStateCheckpointRef,
    ) -> StorageResult<()> {
        self.inner
            .create_group_state_checkpoint(group_id, checkpoint)
    }
    fn restore_group_state_checkpoint(
        &self,
        group_id: &GroupId,
        checkpoint_id: &str,
    ) -> StorageResult<()> {
        self.inner
            .restore_group_state_checkpoint(group_id, checkpoint_id)
    }
    fn list_group_state_checkpoints(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<GroupStateCheckpointRef>> {
        self.inner.list_group_state_checkpoints(group_id)
    }
    fn release_group_state_checkpoint(
        &self,
        group_id: &GroupId,
        checkpoint_id: &str,
    ) -> StorageResult<()> {
        self.inner
            .release_group_state_checkpoint(group_id, checkpoint_id)
    }
}

impl OutboundIntentStorage for FaultStorage {
    fn put_queued_outbound_intent(&self, record: &QueuedOutboundIntent) -> StorageResult<()> {
        self.inner.put_queued_outbound_intent(record)
    }
    fn list_queued_outbound_intents(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<QueuedOutboundIntent>> {
        if self.queued_intent_list_fault.should_fail() {
            return Err(StorageError::Busy(
                "injected retained-intent read lock".into(),
            ));
        }
        self.inner.list_queued_outbound_intents(group_id)
    }
    fn delete_queued_outbound_intent(&self, id: &MessageId) -> StorageResult<()> {
        self.inner.delete_queued_outbound_intent(id)
    }
    fn put_own_commit_intent(
        &self,
        record: &cgka_traits::storage::OwnCommitIntent,
    ) -> StorageResult<()> {
        self.inner.put_own_commit_intent(record)
    }
    fn own_commit_intent(
        &self,
        commit_id: &MessageId,
    ) -> StorageResult<Option<cgka_traits::storage::OwnCommitIntent>> {
        self.inner.own_commit_intent(commit_id)
    }
    fn list_own_commit_intents(
        &self,
        group_id: Option<&GroupId>,
    ) -> StorageResult<Vec<cgka_traits::storage::OwnCommitIntent>> {
        self.inner.list_own_commit_intents(group_id)
    }
    fn delete_own_commit_intent(&self, commit_id: &MessageId) -> StorageResult<()> {
        self.inner.delete_own_commit_intent(commit_id)
    }
    fn put_change_not_delivered(
        &self,
        record: &cgka_traits::storage::ChangeNotDelivered,
    ) -> StorageResult<()> {
        self.inner.put_change_not_delivered(record)
    }
    fn changes_not_delivered(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<cgka_traits::storage::ChangeNotDelivered>> {
        self.inner.changes_not_delivered(group_id)
    }
    fn delete_change_not_delivered(
        &self,
        group_id: &GroupId,
        commit_id: &MessageId,
    ) -> StorageResult<bool> {
        self.inner.delete_change_not_delivered(group_id, commit_id)
    }
}

impl OutboundFanoutStorage for FaultStorage {
    fn put_outbound_fanout(&self, fanout: &OutboundFanout) -> StorageResult<()> {
        self.inner.put_outbound_fanout(fanout)
    }
    fn outbound_fanout(&self, id: &MessageId) -> StorageResult<Option<OutboundFanout>> {
        self.inner.outbound_fanout(id)
    }
    fn list_outbound_fanouts(&self) -> StorageResult<Vec<OutboundFanout>> {
        self.inner.list_outbound_fanouts()
    }
    fn list_outbound_fanouts_for_group(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<OutboundFanout>> {
        self.inner.list_outbound_fanouts_for_group(group_id)
    }
    fn delete_outbound_fanout(&self, id: &MessageId) -> StorageResult<()> {
        self.inner.delete_outbound_fanout(id)
    }
}

impl LeaveRequestStorage for FaultStorage {
    fn put_leave_request(&self, request: &LeaveRequest) -> StorageResult<()> {
        self.inner.put_leave_request(request)
    }
    fn leave_request(&self, group_id: &GroupId) -> StorageResult<Option<LeaveRequest>> {
        self.inner.leave_request(group_id)
    }
    fn clear_leave_request(&self, group_id: &GroupId) -> StorageResult<()> {
        self.inner.clear_leave_request(group_id)
    }
}

impl DisbandRequestStorage for FaultStorage {
    fn put_disband_request(&self, request: &DisbandRequest) -> StorageResult<()> {
        if request.status == DisbandRequestStatus::Pending
            && request.last_prepared_epoch.is_none()
            && self.disband_request_fault.should_fail()
        {
            return Err(StorageError::Busy(
                "injected disband rollback reconciliation lock".into(),
            ));
        }
        self.inner.put_disband_request(request)
    }
    fn disband_request(&self, group_id: &GroupId) -> StorageResult<Option<DisbandRequest>> {
        self.inner.disband_request(group_id)
    }
    fn clear_disband_request(&self, group_id: &GroupId) -> StorageResult<()> {
        self.inner.clear_disband_request(group_id)
    }
}

impl DisbandCandidateStorage for FaultStorage {
    fn put_disband_candidate(&self, candidate: &DisbandCandidate) -> StorageResult<()> {
        self.inner.put_disband_candidate(candidate)
    }
    fn disband_candidate(
        &self,
        group_id: &GroupId,
        commit_id: &MessageId,
    ) -> StorageResult<Option<DisbandCandidate>> {
        self.inner.disband_candidate(group_id, commit_id)
    }
    fn list_disband_candidates(&self, group_id: &GroupId) -> StorageResult<Vec<DisbandCandidate>> {
        self.inner.list_disband_candidates(group_id)
    }
    fn clear_disband_candidates(&self, group_id: &GroupId) -> StorageResult<()> {
        self.inner.clear_disband_candidates(group_id)
    }
}

impl DisbandTombstoneStorage for FaultStorage {
    fn put_disband_tombstone(
        &self,
        group_id: &GroupId,
        tombstone: &cgka_traits::DisbandTombstone,
    ) -> StorageResult<()> {
        self.inner.put_disband_tombstone(group_id, tombstone)
    }
    fn disband_tombstone(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<cgka_traits::DisbandTombstone>> {
        self.inner.disband_tombstone(group_id)
    }
    fn list_disband_tombstones(
        &self,
    ) -> StorageResult<Vec<(GroupId, cgka_traits::DisbandTombstone)>> {
        self.inner.list_disband_tombstones()
    }

    fn mark_disband_tombstone_announced(&self, group_id: &GroupId) -> StorageResult<()> {
        self.inner.mark_disband_tombstone_announced(group_id)
    }
}

impl WelcomeStorage for FaultStorage {
    fn put_welcome(&self, welcome: &PendingWelcome) -> StorageResult<()> {
        self.inner.put_welcome(welcome)
    }
    fn take_welcome(&self, id: &MessageId) -> StorageResult<PendingWelcome> {
        self.inner.take_welcome(id)
    }
    fn list_welcomes(&self) -> StorageResult<Vec<PendingWelcome>> {
        self.inner.list_welcomes()
    }
}

impl CapabilityStorage for FaultStorage {
    fn register_feature(&self, feature: Feature, req: CapabilityRequirement) -> StorageResult<()> {
        self.inner.register_feature(feature, req)
    }
    fn feature_requirement(
        &self,
        feature: &Feature,
    ) -> StorageResult<Option<CapabilityRequirement>> {
        self.inner.feature_requirement(feature)
    }
}

impl ConvergencePolicyStorage for FaultStorage {
    fn put_convergence_policy(&self, group_id: &GroupId, policy: &[u8]) -> StorageResult<()> {
        self.inner.put_convergence_policy(group_id, policy)
    }
    fn convergence_policy(&self, group_id: &GroupId) -> StorageResult<Option<Vec<u8>>> {
        self.inner.convergence_policy(group_id)
    }
}

impl MemberValidationCacheStorage for FaultStorage {
    fn put_validated_tree_marker(&self, group_id: &GroupId, marker: &[u8]) -> StorageResult<()> {
        self.inner.put_validated_tree_marker(group_id, marker)
    }
    fn validated_tree_marker(&self, group_id: &GroupId) -> StorageResult<Option<Vec<u8>>> {
        self.inner.validated_tree_marker(group_id)
    }
}

impl AccountDeviceSignerStorage for FaultStorage {
    fn put_account_device_signer(&self, binding: &AccountDeviceSignerBinding) -> StorageResult<()> {
        self.inner.put_account_device_signer(binding)
    }
    fn account_device_signer(
        &self,
        marmot_identity: &MemberId,
    ) -> StorageResult<Option<AccountDeviceSignerBinding>> {
        self.inner.account_device_signer(marmot_identity)
    }
}

impl AccountDeviceHistoryKeyStorage for FaultStorage {
    fn put_account_device_history_key_if_absent(
        &self,
        key: &AccountDeviceHistoryKey,
    ) -> StorageResult<AccountDeviceHistoryKey> {
        self.inner.put_account_device_history_key_if_absent(key)
    }
    fn account_device_history_key(
        &self,
        marmot_identity: &MemberId,
        ciphersuite: u16,
    ) -> StorageResult<Option<AccountDeviceHistoryKey>> {
        self.inner
            .account_device_history_key(marmot_identity, ciphersuite)
    }
}

impl DeviceGroupWelcomeStorage for FaultStorage {
    fn put_device_group_welcome_expectation(
        &self,
        expectation: &DeviceGroupWelcomeExpectation,
    ) -> StorageResult<()> {
        self.inner.put_device_group_welcome_expectation(expectation)
    }
    fn device_group_welcome_expectation(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<DeviceGroupWelcomeExpectation>> {
        self.inner.device_group_welcome_expectation(group_id)
    }
    fn device_group_welcome_expectations(
        &self,
    ) -> StorageResult<Vec<DeviceGroupWelcomeExpectation>> {
        self.inner.device_group_welcome_expectations()
    }
    fn delete_device_group_welcome_expectation(&self, group_id: &GroupId) -> StorageResult<bool> {
        self.inner.delete_device_group_welcome_expectation(group_id)
    }
}

impl KeyPackageBundleStorage for FaultStorage {
    fn stored_key_package_bundles(&self) -> StorageResult<Vec<StoredKeyPackageBundle>> {
        self.inner.stored_key_package_bundles()
    }

    fn delete_stored_key_package_bundle(&self, storage_key: &[u8]) -> StorageResult<()> {
        self.inner.delete_stored_key_package_bundle(storage_key)
    }

    fn put_welcome_wrap_key(
        &self,
        key: &cgka_traits::peeler::LocalWelcomeWrapKey,
    ) -> StorageResult<()> {
        self.inner.put_welcome_wrap_key(key)
    }

    fn welcome_wrap_key(
        &self,
        key_package_ref: &[u8],
    ) -> StorageResult<Option<cgka_traits::peeler::LocalWelcomeWrapKey>> {
        self.inner.welcome_wrap_key(key_package_ref)
    }

    fn list_welcome_wrap_keys(
        &self,
    ) -> StorageResult<Vec<cgka_traits::peeler::LocalWelcomeWrapKey>> {
        self.inner.list_welcome_wrap_keys()
    }

    fn delete_welcome_wrap_key(&self, key_package_ref: &[u8]) -> StorageResult<()> {
        self.inner.delete_welcome_wrap_key(key_package_ref)
    }
}

impl MaintenanceStorage for FaultStorage {
    fn key_package_lifecycle(
        &self,
        ciphersuite: u16,
    ) -> StorageResult<Option<KeyPackageLifecycleState>> {
        self.inner.key_package_lifecycle(ciphersuite)
    }

    fn list_key_package_lifecycles(&self) -> StorageResult<Vec<(u16, KeyPackageLifecycleState)>> {
        self.inner.list_key_package_lifecycles()
    }

    fn put_key_package_lifecycle(
        &self,
        ciphersuite: u16,
        state: &KeyPackageLifecycleState,
    ) -> StorageResult<()> {
        if self.lifecycle_fault.should_fail() {
            return Err(StorageError::Busy(
                "injected lifecycle-intent write failure".into(),
            ));
        }
        self.inner.put_key_package_lifecycle(ciphersuite, state)
    }

    fn group_maintenance(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<GroupMaintenanceState>> {
        self.inner.group_maintenance(group_id)
    }

    fn put_group_maintenance(&self, state: &GroupMaintenanceState) -> StorageResult<()> {
        self.inner.put_group_maintenance(state)
    }

    fn delete_group_maintenance(&self, group_id: &GroupId) -> StorageResult<()> {
        self.inner.delete_group_maintenance(group_id)
    }

    fn put_maintenance_obligation(&self, record: &MaintenanceObligation) -> StorageResult<()> {
        self.inner.put_maintenance_obligation(record)
    }

    fn maintenance_obligation(
        &self,
        id: &MessageId,
    ) -> StorageResult<Option<MaintenanceObligation>> {
        self.inner.maintenance_obligation(id)
    }

    fn list_maintenance_obligations(&self) -> StorageResult<Vec<MaintenanceObligation>> {
        self.inner.list_maintenance_obligations()
    }

    fn list_maintenance_obligations_for_group(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<MaintenanceObligation>> {
        self.inner.list_maintenance_obligations_for_group(group_id)
    }

    fn delete_maintenance_obligation(&self, id: &MessageId) -> StorageResult<()> {
        self.inner.delete_maintenance_obligation(id)
    }

    fn put_group_evolution(&self, record: &DurableGroupEvolution) -> StorageResult<()> {
        self.inner.put_group_evolution(record)
    }

    fn group_evolution(&self, id: &MessageId) -> StorageResult<Option<DurableGroupEvolution>> {
        self.inner.group_evolution(id)
    }

    fn list_group_evolutions(&self) -> StorageResult<Vec<DurableGroupEvolution>> {
        self.inner.list_group_evolutions()
    }

    fn list_group_evolutions_for_group(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Vec<DurableGroupEvolution>> {
        self.inner.list_group_evolutions_for_group(group_id)
    }

    fn delete_group_evolution(&self, id: &MessageId) -> StorageResult<()> {
        self.inner.delete_group_evolution(id)
    }

    fn put_transport_fanout(&self, record: &DurableTransportFanout) -> StorageResult<()> {
        self.inner.put_transport_fanout(record)
    }

    fn transport_fanout(&self, id: &MessageId) -> StorageResult<Option<DurableTransportFanout>> {
        self.inner.transport_fanout(id)
    }

    fn list_transport_fanouts(&self) -> StorageResult<Vec<DurableTransportFanout>> {
        self.inner.list_transport_fanouts()
    }

    fn delete_transport_fanout(&self, id: &MessageId) -> StorageResult<()> {
        self.inner.delete_transport_fanout(id)
    }

    fn periodic_maintenance_policy(&self) -> StorageResult<PeriodicMaintenancePolicy> {
        self.inner.periodic_maintenance_policy()
    }

    fn put_periodic_maintenance_policy(
        &self,
        policy: PeriodicMaintenancePolicy,
    ) -> StorageResult<()> {
        self.inner.put_periodic_maintenance_policy(policy)
    }
}

impl ConvergencePassStorage for FaultStorage {
    fn convergence_pass(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<cgka_traits::DurableConvergencePass>> {
        self.inner.convergence_pass(group_id)
    }

    fn put_convergence_pass(
        &self,
        pass: &cgka_traits::DurableConvergencePass,
    ) -> StorageResult<()> {
        self.inner.put_convergence_pass(pass)
    }

    fn list_convergence_passes(&self) -> StorageResult<Vec<cgka_traits::DurableConvergencePass>> {
        self.inner.list_convergence_passes()
    }

    fn delete_convergence_pass(&self, group_id: &GroupId) -> StorageResult<()> {
        self.inner.delete_convergence_pass(group_id)
    }
}

impl cgka_traits::storage::DeferredPeelGenerationStorage for FaultStorage {
    fn deferred_peel_generation(
        &self,
        group_id: &GroupId,
    ) -> StorageResult<Option<cgka_traits::storage::DeferredPeelGeneration>> {
        self.inner.deferred_peel_generation(group_id)
    }

    fn put_deferred_peel_generation(
        &self,
        generation: &cgka_traits::storage::DeferredPeelGeneration,
    ) -> StorageResult<()> {
        self.inner.put_deferred_peel_generation(generation)
    }

    fn delete_deferred_peel_generation(&self, group_id: &GroupId) -> StorageResult<()> {
        self.inner.delete_deferred_peel_generation(group_id)
    }
}

impl cgka_traits::storage::RatchetTreeCustodyStorage for FaultStorage {
    fn put_outbound_ratchet_tree_blob(
        &self,
        blob: &cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlob,
    ) -> StorageResult<()> {
        self.inner.put_outbound_ratchet_tree_blob(blob)
    }
    fn get_outbound_ratchet_tree_blob(
        &self,
        blob_sha256: &[u8; 32],
    ) -> StorageResult<Option<cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlob>> {
        self.inner.get_outbound_ratchet_tree_blob(blob_sha256)
    }
    fn find_outbound_ratchet_tree_blob_by_commit(
        &self,
        group_id: &GroupId,
        commit_id: &MessageId,
    ) -> StorageResult<Option<cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlob>> {
        self.inner
            .find_outbound_ratchet_tree_blob_by_commit(group_id, commit_id)
    }
    fn list_outbound_ratchet_tree_blobs(
        &self,
        group_id: Option<&GroupId>,
        state: Option<cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlobState>,
    ) -> StorageResult<Vec<cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlob>> {
        self.inner.list_outbound_ratchet_tree_blobs(group_id, state)
    }
    fn list_outbound_ratchet_tree_blob_metadata(
        &self,
        group_id: Option<&GroupId>,
        state: Option<cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlobState>,
    ) -> StorageResult<Vec<cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlobMetadata>>
    {
        self.inner
            .list_outbound_ratchet_tree_blob_metadata(group_id, state)
    }
    fn record_ratchet_tree_blob_attempted_locators(
        &self,
        blob_sha256: &[u8; 32],
        attempted_locators: &[cgka_traits::ratchet_tree_reference::RatchetTreeLocator],
    ) -> StorageResult<()> {
        self.inner
            .record_ratchet_tree_blob_attempted_locators(blob_sha256, attempted_locators)
    }
    fn attach_ratchet_tree_blob_locators(
        &self,
        blob_sha256: &[u8; 32],
        locators: &[cgka_traits::ratchet_tree_reference::RatchetTreeLocator],
        uploaded_at: u64,
    ) -> StorageResult<()> {
        self.inner
            .attach_ratchet_tree_blob_locators(blob_sha256, locators, uploaded_at)
    }
    fn release_ratchet_tree_blob(
        &self,
        blob_sha256: &[u8; 32],
        released_at: u64,
        available_until: u64,
    ) -> StorageResult<()> {
        self.inner
            .release_ratchet_tree_blob(blob_sha256, released_at, available_until)
    }
    fn record_ratchet_tree_blob_verification(
        &self,
        blob_sha256: &[u8; 32],
        verified_at: u64,
    ) -> StorageResult<()> {
        self.inner
            .record_ratchet_tree_blob_verification(blob_sha256, verified_at)
    }
    fn schedule_ratchet_tree_blob_retry(
        &self,
        blob_sha256: &[u8; 32],
        repair_attempts: u32,
        next_retry_at: u64,
    ) -> StorageResult<()> {
        self.inner
            .schedule_ratchet_tree_blob_retry(blob_sha256, repair_attempts, next_retry_at)
    }
    fn condemn_ratchet_tree_blob(
        &self,
        blob_sha256: &[u8; 32],
        reason: &str,
        cancel_active_custody: bool,
        now: u64,
    ) -> StorageResult<()> {
        self.inner
            .condemn_ratchet_tree_blob(blob_sha256, reason, cancel_active_custody, now)
    }
    fn update_ratchet_tree_blob_delete_progress(
        &self,
        blob_sha256: &[u8; 32],
        remaining_locators: &[cgka_traits::ratchet_tree_reference::RatchetTreeLocator],
        delete_attempts: u32,
        next_retry_at: Option<u64>,
    ) -> StorageResult<()> {
        self.inner.update_ratchet_tree_blob_delete_progress(
            blob_sha256,
            remaining_locators,
            delete_attempts,
            next_retry_at,
        )
    }
    fn delete_outbound_ratchet_tree_blob(&self, blob_sha256: &[u8; 32]) -> StorageResult<()> {
        self.inner.delete_outbound_ratchet_tree_blob(blob_sha256)
    }
    fn put_ratchet_tree_invite_custody(
        &self,
        records: &[cgka_traits::ratchet_tree_reference::RatchetTreeInviteCustodyRecord],
    ) -> StorageResult<()> {
        self.inner.put_ratchet_tree_invite_custody(records)
    }
    fn get_ratchet_tree_invite_custody(
        &self,
        custody_id: &str,
    ) -> StorageResult<Option<cgka_traits::ratchet_tree_reference::RatchetTreeInviteCustodyRecord>>
    {
        self.inner.get_ratchet_tree_invite_custody(custody_id)
    }
    fn list_ratchet_tree_invite_custody(
        &self,
        group_id: Option<&GroupId>,
        state: Option<cgka_traits::ratchet_tree_reference::RatchetTreeInviteCustodyState>,
    ) -> StorageResult<Vec<cgka_traits::ratchet_tree_reference::RatchetTreeInviteCustodyRecord>>
    {
        self.inner.list_ratchet_tree_invite_custody(group_id, state)
    }
    fn update_ratchet_tree_invite_custody_state(
        &self,
        custody_id: &str,
        state: cgka_traits::ratchet_tree_reference::RatchetTreeInviteCustodyState,
        observed_at: u64,
    ) -> StorageResult<()> {
        self.inner
            .update_ratchet_tree_invite_custody_state(custody_id, state, observed_at)
    }
    fn dismiss_expired_ratchet_tree_invite_custody(
        &self,
        custody_id: &str,
        observed_at: u64,
    ) -> StorageResult<()> {
        self.inner
            .dismiss_expired_ratchet_tree_invite_custody(custody_id, observed_at)
    }
    fn condemn_group_ratchet_tree_blobs(
        &self,
        group_id: &GroupId,
        reason: &str,
        now: u64,
    ) -> StorageResult<()> {
        self.inner
            .condemn_group_ratchet_tree_blobs(group_id, reason, now)
    }
}

impl StorageProvider for FaultStorage {
    type Mls = <SqliteAccountStorage as StorageProvider>::Mls;

    fn mls_storage(&self) -> &Self::Mls {
        self.inner.mls_storage()
    }

    fn pending_ref_high_water(&self) -> StorageResult<u64> {
        self.inner.pending_ref_high_water()
    }

    fn maintenance_storage(&self) -> Option<&dyn MaintenanceStorage> {
        Some(self)
    }

    fn with_transaction<T, E, F>(&self, f: F) -> Result<T, E>
    where
        Self: Sized,
        E: From<StorageError>,
        F: FnOnce(&Self) -> Result<T, E>,
    {
        // Drive the real SQLite BEGIN/COMMIT on the inner connection, but run
        // the closure against the wrapper so its (delegating, fault-injecting)
        // writes join the same transaction and roll back together.
        self.inner.with_transaction(|_inner| f(self))
    }

    fn with_group_savepoint<T, E, F>(
        &self,
        group_id: &GroupId,
        fallback_snapshot: &str,
        f: F,
    ) -> Result<T, E>
    where
        Self: Sized,
        E: From<StorageError>,
        F: FnOnce(&Self) -> Result<T, E>,
    {
        // Same delegation as `with_transaction`: the real savepoint, with the
        // wrapper's fault-injecting writes inside it.
        self.inner
            .with_group_savepoint(group_id, fallback_snapshot, |_inner| f(self))
    }

    fn has_atomic_group_savepoints(&self) -> bool {
        self.inner.has_atomic_group_savepoints()
    }

    fn backend(&self) -> Backend {
        self.inner.backend()
    }
}

/// Returns the engine plus a storage handle that shares the same underlying
/// connection (`SqliteAccountStorage` is `Clone` over a shared connection), so
/// the test can read durable state out-of-band to assert the rollback invariant.
fn build_fault_engine(
    id: &[u8],
    fault: ProcessedFault,
) -> (cgka_engine::Engine<FaultStorage>, SqliteAccountStorage) {
    let inner = SqliteAccountStorage::in_memory_for_test().unwrap();
    let handle = inner.clone();
    let engine = EngineBuilder::new(FaultStorage {
        message_rows: Arc::default(),
        inner,
        fault,
        lifecycle_fault: ProcessedFault::default(),
        disband_request_fault: ProcessedFault::default(),
        queued_intent_list_fault: ProcessedFault::default(),
        confirmation_fault: ConfirmationFault::default(),
    })
    .legacy_compatibility_profile()
    .identity(pad32(id))
    .account_identity_proof_signer(proof_signer(id))
    .feature_registry(registry_with_reactions())
    .peeler(Box::new(MockPeeler))
    .build()
    .unwrap();
    (engine, handle)
}

#[test]
fn disband_publish_failure_reconciliation_is_atomic_and_retryable() {
    let inner = SqliteAccountStorage::in_memory_for_test().unwrap();
    let handle = inner.clone();
    let disband_request_fault = ProcessedFault::default();
    let mut alice = EngineBuilder::new(FaultStorage {
        message_rows: Arc::default(),
        inner,
        fault: ProcessedFault::default(),
        lifecycle_fault: ProcessedFault::default(),
        disband_request_fault: disband_request_fault.clone(),
        queued_intent_list_fault: ProcessedFault::default(),
        confirmation_fault: ConfirmationFault::default(),
    })
    .identity(pad32(b"alice-disband-rollback"))
    .account_identity_proof_signer(proof_signer(b"alice-disband-rollback"))
    .protocol_profile(cgka_traits::group::ProtocolProfile::Current)
    .feature_registry(registry_with_reactions())
    .peeler(Box::new(MockPeeler))
    .build()
    .unwrap();
    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "terminal rollback".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    assert!(matches!(
        created,
        SendResult::FoundingGroupCreated { ref welcomes } if welcomes.is_empty()
    ));

    assert!(matches!(
        alice
            .send(SendIntent::Disband {
                group_id: group_id.clone(),
            })
            .unwrap(),
        SendResult::DisbandRequested { .. }
    ));
    let prepared = alice.advance_convergence(&group_id).unwrap();
    let pending = match prepared.as_slice() {
        [SendResult::GroupEvolution { pending, .. }] => *pending,
        other => panic!("expected prepared disband commit, got {other:?}"),
    };
    assert!(
        handle
            .disband_request(&group_id)
            .unwrap()
            .unwrap()
            .last_prepared_epoch
            .is_some()
    );

    let before_request = handle.disband_request(&group_id).unwrap();
    let before_candidates = handle.list_disband_candidates(&group_id).unwrap();
    let before_record = handle.get_group(&group_id).unwrap();
    let before_mls = stored_mls_group(&handle, &group_id);
    assert!(before_mls.pending_commit().is_some());
    disband_request_fault.arm(1);
    let error = alice.publish_failed(pending).unwrap_err();
    assert!(error.is_transient(), "unexpected rollback error: {error:?}");
    assert!(
        matches!(error, EngineError::Storage(StorageError::Busy(ref reason)) if reason == "injected disband rollback reconciliation lock"),
        "{error:?}"
    );
    assert_eq!(handle.disband_request(&group_id).unwrap(), before_request);
    assert_eq!(
        handle.list_disband_candidates(&group_id).unwrap(),
        before_candidates
    );
    assert_eq!(handle.get_group(&group_id).unwrap(), before_record);
    let after_mls = stored_mls_group(&handle, &group_id);
    assert_eq!(after_mls.epoch(), before_mls.epoch());
    assert!(
        after_mls.pending_commit().is_some(),
        "failed rollback must retain the actual pending MLS commit"
    );
    assert!(matches!(
        alice.epoch_state(&group_id),
        Some(cgka_traits::EpochState::PendingPublish(_))
    ));
    assert!(
        handle
            .disband_request(&group_id)
            .unwrap()
            .unwrap()
            .last_prepared_epoch
            .is_some(),
        "failed transaction must retain the prepared request state"
    );

    alice
        .publish_failed(pending)
        .expect("same pending slot remains retryable");
    let request = handle.disband_request(&group_id).unwrap().unwrap();
    assert_eq!(request.status, DisbandRequestStatus::Pending);
    assert_eq!(request.last_prepared_epoch, None);
    assert!(matches!(
        alice.epoch_state(&group_id),
        Some(cgka_traits::EpochState::Stable { .. })
    ));
}

#[test]
fn lifecycle_retirement_deletes_an_expired_wire_bundle() {
    use openmls::prelude::{
        BasicCredential, CredentialWithKey, KeyPackage as MlsKeyPackage, Lifetime, MlsMessageOut,
    };
    use openmls_basic_credential::SignatureKeyPair;
    use openmls_traits::OpenMlsProvider as _;
    use openmls_traits::storage::StorageProvider as OpenMlsStorageProvider;
    use openmls_traits::types::Ciphersuite;
    use tls_codec::Serialize as _;

    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut engine = current_client(
        b"key-package-retirement",
        storage.clone(),
        &ManualConvergenceClock::new(1_000, 10_000),
    );
    let mut state = KeyPackageLifecycleState::slot_only("stable-slot".into());
    engine
        .stage_key_package_replacement(&mut state, Timestamp(10_000), 60, Vec::new())
        .unwrap();
    let keep = storage.stored_key_package_bundles().unwrap();

    let provider = openmls_rust_crypto::OpenMlsRustCrypto::default();
    let ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
    let signer = SignatureKeyPair::new(ciphersuite.signature_algorithm()).unwrap();
    let bundle = MlsKeyPackage::builder()
        .key_package_lifetime(Lifetime::init(1_000, 2_000))
        .build(
            ciphersuite,
            &provider,
            &signer,
            CredentialWithKey {
                credential: BasicCredential::new(engine.self_id().as_slice().to_vec()).into(),
                signature_key: signer.public().into(),
            },
        )
        .unwrap();
    let expired = bundle.key_package();
    let reference = expired.hash_ref(provider.crypto()).unwrap();
    OpenMlsStorageProvider::write_key_package(storage.mls_storage(), &reference, &bundle).unwrap();
    assert_eq!(storage.stored_key_package_bundles().unwrap().len(), 2);
    let message: MlsMessageOut = expired.clone().into();
    let retired = cgka_traits::engine::KeyPackage::new(message.tls_serialize_detached().unwrap());
    assert!(matches!(
        cgka_engine::key_package::key_package_metadata(&retired),
        Err(EngineError::InvalidKeyPackageLifetime { .. })
    ));

    engine
        .promote_key_package_lifecycle(&[retired], &state)
        .unwrap();
    assert_eq!(storage.stored_key_package_bundles().unwrap(), keep);
    assert_eq!(
        storage
            .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
            .unwrap(),
        Some(state)
    );
}

#[test]
fn key_package_bundle_and_lifecycle_intent_roll_back_together() {
    let inner = SqliteAccountStorage::in_memory_for_test().unwrap();
    let handle = inner.clone();
    let lifecycle_fault = ProcessedFault::default();
    let mut engine = EngineBuilder::new(FaultStorage {
        message_rows: Arc::default(),
        inner,
        fault: ProcessedFault::default(),
        lifecycle_fault: lifecycle_fault.clone(),
        disband_request_fault: ProcessedFault::default(),
        queued_intent_list_fault: ProcessedFault::default(),
        confirmation_fault: ConfirmationFault::default(),
    })
    .identity(pad32(b"alice-maintenance"))
    .account_identity_proof_signer(proof_signer(b"alice-maintenance"))
    .feature_registry(registry_with_reactions())
    .peeler(Box::new(MockPeeler))
    .build()
    .unwrap();
    let mut state = KeyPackageLifecycleState {
        stable_slot_id: "stable-slot".into(),
        phase: MaintenancePhase::Complete,
        current_key_package: None,
        current_key_package_ref: None,
        current_not_before: None,
        current_not_after: None,
        authored_event_id: None,
        authored_event_created_at: None,
        authored_signed_event: None,
        publication_targets: Vec::new(),
        refresh_at: None,
        upgrade_rotation_recorded: false,
        generation_revision: 0,
        last_consumed_key_package_ref: None,
        last_consumed_at: None,
        retained_private_material: Vec::new(),
        pending_replacement: None,
        unusable_artifact_replaced_by: None,
        slot_withdrawn_at: None,
        slot_withdrawal_pending_at: None,
    };

    lifecycle_fault.arm(1);
    let error = engine
        .stage_key_package_replacement(&mut state, Timestamp(10_000), 60, Vec::new())
        .expect_err("the injected lifecycle write must abort the transaction");
    assert!(
        matches!(error, EngineError::Storage(StorageError::Busy(ref reason)) if reason == "injected lifecycle-intent write failure"),
        "{error:?}"
    );

    assert!(
        handle.stored_key_package_bundles().unwrap().is_empty(),
        "a failed lifecycle-intent write must not orphan private init-key material"
    );
    assert!(
        handle
            .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
            .unwrap()
            .is_none()
    );
    assert!(state.pending_replacement.is_none());

    engine
        .stage_key_package_replacement(&mut state, Timestamp(10_000), 60, Vec::new())
        .unwrap();
    state
        .pending_replacement
        .as_mut()
        .unwrap()
        .generation_revision = 0;
    handle
        .put_key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID, &state)
        .unwrap();
    let old_state = state.clone();
    let old_bundles = handle.stored_key_package_bundles().unwrap();
    lifecycle_fault.arm(1);
    let error = engine
        .stage_key_package_replacement(&mut state, Timestamp(10_001), 60, Vec::new())
        .expect_err("superseding an old pending bundle must also be atomic");
    assert!(
        matches!(error, EngineError::Storage(StorageError::Busy(ref reason)) if reason == "injected lifecycle-intent write failure"),
        "{error:?}"
    );
    assert_eq!(state, old_state);
    assert_eq!(
        handle
            .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
            .unwrap(),
        Some(old_state.clone())
    );
    assert_eq!(handle.stored_key_package_bundles().unwrap(), old_bundles);
    engine
        .stage_key_package_replacement(&mut state, Timestamp(10_001), 60, Vec::new())
        .unwrap();
    assert_eq!(
        state.retained_private_material[0].key_package,
        old_state.pending_replacement.unwrap().key_package
    );
    assert!(
        state.retained_private_material[0].awaiting_confirmed_replacement,
        "no replacement is confirmed yet, so the superseded bundle's grace has not started"
    );
    assert_eq!(handle.stored_key_package_bundles().unwrap().len(), 2);
}

#[test]
fn confirm_published_recovers_from_transient_lock_on_processed_write() {
    let fault = ProcessedFault::default();
    let (mut alice, storage) = build_fault_engine(b"alice", fault.clone());
    let mut bob = build(b"bob");
    let mut carol = build(b"carol");

    // Bootstrap a 2-member group (fault disarmed).
    let bob_kp = bob.fresh_key_package().unwrap();
    let (gid, create) = alice
        .create_group(CreateGroupRequest {
            name: "g".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let pending = match create {
        SendResult::GroupCreated { pending, .. } => pending,
        _ => unreachable!(),
    };
    alice.confirm_published(pending).unwrap();
    assert_eq!(alice.epoch(&gid).unwrap().0, 1);

    // Invite carol — staged, on the wire, awaiting confirm.
    let carol_kp = carol.fresh_key_package().unwrap();
    let invite = alice
        .send(SendIntent::Invite {
            group_id: gid.clone(),
            key_packages: vec![carol_kp],
            initial_admins: vec![],
        })
        .unwrap();
    let inv_pending = match invite {
        SendResult::GroupEvolution { pending, .. } => pending,
        _ => panic!("expected GroupEvolution"),
    };

    // Durable baseline before the confirm: the invite is staged but unmerged, so
    // the persisted Marmot record still sits at the pre-merge epoch. (`epoch()`
    // reports the *projected* epoch during pending, so it can't witness the
    // rollback — the persisted record can.)
    let persisted_epoch_before = storage.get_group(&gid).unwrap().epoch.0;
    assert_eq!(persisted_epoch_before, 1, "record unmerged before confirm");

    // Arm the lock for the confirm's `Processed` write, then confirm.
    let before_record = storage.get_group(&gid).unwrap();
    let before_rows = sorted_message_rows(&storage, &gid, EpochId(persisted_epoch_before));
    let before_mls = stored_mls_group(&storage, &gid);
    assert!(before_mls.pending_commit().is_some());
    let before_leaf =
        tls_codec::Serialize::tls_serialize_detached(before_mls.own_leaf_node().unwrap()).unwrap();
    fault.arm(1);
    let first = alice.confirm_published(inv_pending);
    let err = first.expect_err("confirm must surface the injected lock, not swallow it");
    assert!(
        err.is_transient(),
        "lock must surface as a transient error, got {err:?}"
    );

    assert!(
        matches!(err, EngineError::Storage(StorageError::Busy(ref reason)) if reason == "injected confirm-path lock"),
        "{err:?}"
    );
    let after_mls = stored_mls_group(&storage, &gid);
    assert_eq!(after_mls.epoch(), before_mls.epoch());
    assert!(
        after_mls.pending_commit().is_some(),
        "failed confirm must retain the actual staged MLS commit"
    );
    assert_eq!(
        tls_codec::Serialize::tls_serialize_detached(after_mls.own_leaf_node().unwrap()).unwrap(),
        before_leaf
    );
    assert_eq!(storage.get_group(&gid).unwrap(), before_record);
    assert_eq!(
        sorted_message_rows(&storage, &gid, EpochId(persisted_epoch_before)),
        before_rows
    );

    // The durable transaction (merge + record mirror + `Processed` write) rolled
    // back as a unit: the persisted record is still at the pre-merge epoch, so no
    // partial write survived the injected lock. This is the rollback invariant —
    // without it, a half-applied merge could persist while the slot stayed
    // retryable, diverging the record from the MLS state.
    assert_eq!(
        storage.get_group(&gid).unwrap().epoch.0,
        persisted_epoch_before,
        "rolled-back confirm must leave the persisted record unchanged"
    );
    // The pending slot was never consumed either, so the retry below converges.

    // Retrying the SAME pending must now succeed — this is the orphan check.
    // Before the fix, the pending slot was already consumed and this returned
    // `EngineError::UnknownPending`.
    alice
        .confirm_published(inv_pending)
        .expect("retry after a transient lock must converge, not orphan the commit");

    assert_eq!(alice.epoch(&gid).unwrap().0, 2);
    assert_eq!(
        alice.members(&gid).unwrap().len(),
        3,
        "alice + bob + carol after retried confirm"
    );

    // The slot is now genuinely consumed: a further confirm is UnknownPending.
    let third = alice.confirm_published(inv_pending);
    assert!(matches!(third, Err(EngineError::UnknownPending)));
}

/// A failure after the MLS merge must preserve its source tree, pending slot,
/// activity and native leaf delta until the same confirmation succeeds.
#[test]
fn confirmation_anchor_and_membership_failures_preserve_author_effects() {
    use cgka_traits::engine::{GroupEvent, GroupStateChange};
    use cgka_traits::group::ProtocolProfile;

    for fail_anchor in [true, false] {
        for remove_member in [false, true] {
            let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
            let fault = ConfirmationFault::default();
            let mut alice = EngineBuilder::new(FaultStorage {
                inner: storage.clone(),
                message_rows: Arc::default(),
                fault: ProcessedFault::default(),
                lifecycle_fault: ProcessedFault::default(),
                disband_request_fault: ProcessedFault::default(),
                queued_intent_list_fault: ProcessedFault::default(),
                confirmation_fault: fault.clone(),
            })
            .identity(pad32(b"confirmation-alice"))
            .account_identity_proof_signer(proof_signer(b"confirmation-alice"))
            .protocol_profile(ProtocolProfile::Current)
            .peeler(Box::new(MockPeeler))
            .build()
            .unwrap();
            let peer = |seed: &[u8]| {
                EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
                    .identity(pad32(seed))
                    .account_identity_proof_signer(proof_signer(seed))
                    .protocol_profile(ProtocolProfile::Current)
                    .peeler(Box::new(MockPeeler))
                    .build()
                    .unwrap()
            };
            let mut bob = peer(b"confirmation-bob");
            let mut carol = peer(b"confirmation-carol");
            let (group_id, created) = alice
                .create_group(CreateGroupRequest {
                    name: "source profile".into(),
                    description: String::new(),
                    members: vec![
                        bob.fresh_key_package().unwrap(),
                        carol.fresh_key_package().unwrap(),
                    ],
                    required_features: vec![],
                    app_components: vec![],
                    initial_admins: vec![],
                })
                .unwrap();
            let SendResult::FoundingGroupCreated { welcomes } = created else {
                panic!("current-profile founding creation");
            };
            let carol_id = carol.self_id();
            let welcome = seal_and_bind(&mut alice, &welcomes)
                .into_iter()
                .find(|welcome| {
                    matches!(
                        &welcome.envelope,
                        TransportEnvelope::Welcome { recipient } if recipient == &carol_id
                    )
                })
                .unwrap();
            join_raw(&mut carol, welcome).unwrap();
            alice.drain_events();
            carol.drain_events();
            let before_membership = alice.canonical_group_membership(&group_id).unwrap();
            let intent = if remove_member {
                SendIntent::RemoveMembers {
                    group_id: group_id.clone(),
                    members: vec![bob.self_id()],
                }
            } else {
                SendIntent::UpdateGroupData {
                    group_id: group_id.clone(),
                    name: Some("confirmed profile".into()),
                    description: None,
                }
            };
            let SendResult::GroupEvolution {
                mut msg, pending, ..
            } = alice.send(intent).unwrap()
            else {
                panic!("one pending evolution");
            };
            alice.drain_events();
            let before = storage.get_group(&group_id).unwrap();
            fault.epoch.store(2, Ordering::SeqCst);
            fault.after_anchor.store(0, Ordering::SeqCst);
            if fail_anchor {
                fault.anchor.arm(1);
            } else {
                fault.membership.arm(1);
            }
            let error = alice.confirm_published(pending).unwrap_err();
            assert!(
                error.is_transient(),
                "storage faults retain their retry classification"
            );
            assert!(format!("{error:?}").contains(if fail_anchor {
                "injected post-merge anchor write"
            } else {
                "injected late membership read"
            }));
            let rolled_back = storage.get_group(&group_id).unwrap();
            assert_eq!(rolled_back.epoch, before.epoch);
            assert_eq!(rolled_back.name, before.name);
            assert_eq!(rolled_back.members, before.members);
            assert_eq!(
                alice
                    .canonical_group_membership(&group_id)
                    .unwrap()
                    .member_leaves,
                before_membership.member_leaves,
                "the authoritative MLS tree rolled back with the group record"
            );
            assert_eq!(
                storage.get_message(&msg.id).unwrap().state,
                MessageState::Sent
            );
            assert!(
                alice.drain_events().is_empty(),
                "failed confirmation emitted activity"
            );
            assert!(
                !retained_anchor_snapshot_names(&storage, &group_id)
                    .contains(&"openmls-retained-anchor-2".to_owned())
            );

            alice.confirm_published(pending).unwrap();
            let author_events = alice.drain_events();
            let activity = |events: &[GroupEvent]| {
                events.iter().filter_map(|event| match event {
                    GroupEvent::GroupStateChanged { group_id, epoch, actor, change, .. } => {
                        assert_eq!(*epoch, EpochId(2));
                        assert_eq!(actor.as_ref(), Some(&alice.self_id()));
                        assert!(matches!(change,
                            GroupStateChange::MemberRemoved { .. } if remove_member)
                            || matches!(change, GroupStateChange::GroupRenamed { .. } if !remove_member));
                        Some(cgka_traits::app_event::group_system_event_material(
                            group_id, epoch.0, actor.as_ref(), change,
                        ).unwrap().message_id_hex)
                    }
                    _ => None,
                }).collect::<Vec<_>>()
            };
            let author_activity = activity(&author_events);
            assert_eq!(
                author_activity.len(),
                1,
                "exactly one authored state change"
            );
            let removed = author_events
                .iter()
                .filter_map(|event| match event {
                    GroupEvent::GroupMemberLeavesRemoved {
                        epoch,
                        leaves,
                        departed_members,
                        ..
                    } => {
                        assert_eq!(*epoch, EpochId(2));
                        assert_eq!(leaves.len(), 1);
                        assert_eq!(leaves[0].member, bob.self_id());
                        assert_eq!(departed_members, &vec![bob.self_id()]);
                        Some(())
                    }
                    _ => None,
                })
                .count();
            assert_eq!(removed, usize::from(remove_member));
            msg.envelope = TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            };
            carol
                .buffer_openmls_convergence_message_at(&group_id, msg, 1_000)
                .unwrap();
            carol
                .converge_stored_openmls_messages_at(&group_id, 1_000_000)
                .unwrap();
            assert_eq!(activity(&carol.drain_events()), author_activity);
            assert!(matches!(
                alice.confirm_published(pending),
                Err(EngineError::UnknownPending)
            ));
            assert!(
                alice.drain_events().is_empty(),
                "confirmation emitted twice"
            );
        }
    }
}

/// Replay is ancillary to an already durable confirmation. Its transient read
/// failure must arm normal scheduling instead of orphaning the consumed slot;
/// 96 retained messages drain in multiple turns sharing the 64-row allowance.
#[test]
fn confirmed_publish_retries_failed_inbound_replay_through_normal_advance() {
    use cgka_traits::engine::{GroupEvent, GroupStateChange};

    #[derive(Clone, Copy)]
    enum Advance {
        Drain,
        Inputs,
        DeterministicInputs,
    }
    fn advance_replay(
        engine: &mut cgka_engine::Engine<FaultStorage>,
        group_id: &GroupId,
        mode: Advance,
        now_ms: u64,
    ) -> Result<(), EngineError> {
        match mode {
            Advance::Drain => engine.advance_convergence(group_id).map(|_| ()),
            Advance::Inputs => engine.advance_convergence_inputs(group_id).map(|_| ()),
            Advance::DeterministicInputs => engine
                .advance_convergence_inputs_until_settled(group_id, now_ms)
                .map(|_| ()),
        }
    }
    for mode in [
        Advance::Drain,
        Advance::Inputs,
        Advance::DeterministicInputs,
    ] {
        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let fault = ConfirmationFault::default();
        let clock = ManualConvergenceClock::new(1_000, 10_000);
        let mut alice = EngineBuilder::new(FaultStorage {
            inner: storage.clone(),
            message_rows: Arc::default(),
            fault: ProcessedFault::default(),
            lifecycle_fault: ProcessedFault::default(),
            disband_request_fault: ProcessedFault::default(),
            queued_intent_list_fault: ProcessedFault::default(),
            confirmation_fault: fault.clone(),
        })
        .legacy_compatibility_profile()
        .identity(pad32(b"replay-alice"))
        .account_identity_proof_signer(proof_signer(b"replay-alice"))
        .feature_registry(registry_with_reactions())
        .peeler(Box::new(MockPeeler))
        .convergence_clock(Arc::new(clock.clone()))
        .build()
        .unwrap();
        let mut bob = build(b"replay-bob");
        let group_id = group_with_bob(&mut alice, &mut bob);
        alice.drain_events();
        let SendResult::GroupEvolution { pending, .. } = alice
            .send(SendIntent::UpdateGroupData {
                group_id: group_id.clone(),
                name: Some("confirmed despite replay failure".into()),
                description: None,
            })
            .unwrap()
        else {
            panic!("rename stages a commit");
        };
        let mut expected_apps = vec![
            cgka_traits::app_event::MarmotAppEvent::decode(&app_payload_for(
                &bob,
                "retained across confirmation",
            ))
            .unwrap(),
        ];
        let SendResult::ApplicationMessage { mut msg, .. } = bob
            .send(SendIntent::AppMessage {
                group_id: group_id.clone(),
                payload: app_payload_for(&bob, "retained across confirmation"),
                expected_epoch: None,
                only_to_members: None,
            })
            .unwrap()
        else {
            panic!("peer application message");
        };
        msg.envelope = TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        };
        assert!(matches!(
            alice.ingest(msg.clone()).unwrap(),
            IngestOutcome::Buffered { .. }
        ));
        let mut retained_ids = vec![msg.id.clone()];
        for index in 1..96 {
            let SendResult::ApplicationMessage { mut msg, .. } = bob
                .send(SendIntent::AppMessage {
                    group_id: group_id.clone(),
                    payload: {
                        let payload = app_payload_for(&bob, &format!("retained message {index}"));
                        expected_apps.push(
                            cgka_traits::app_event::MarmotAppEvent::decode(&payload).unwrap(),
                        );
                        payload
                    },
                    expected_epoch: None,
                    only_to_members: None,
                })
                .unwrap()
            else {
                panic!("peer application message");
            };
            msg.envelope = TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            };
            retained_ids.push(msg.id.clone());
            assert!(matches!(
                alice.ingest(msg).unwrap(),
                IngestOutcome::Buffered { .. }
            ));
        }
        alice.drain_events();
        fault.replay.arm(2);
        alice
            .confirm_published(pending)
            .expect("durable confirmation succeeds");
        let author_events = alice.drain_events();
        assert_eq!(
            author_events
                .iter()
                .filter(|event| matches!(
                    event,
                    GroupEvent::GroupStateChanged {
                        change: GroupStateChange::GroupRenamed { .. },
                        ..
                    }
                ))
                .count(),
            1
        );
        assert!(alice.drain_pending_convergence_groups().contains(&group_id));
        assert_eq!(
            alice
                .prepare_convergence_cutoff_delay_ms(&group_id)
                .unwrap(),
            Some(0),
            "worker readiness must retain replay after the notification is drained"
        );
        assert!(
            !alice.has_pending_convergence_inputs(&group_id).unwrap(),
            "a raw application retry must not gate outbound work"
        );
        #[cfg(feature = "test-conformance-snapshot")]
        assert!(
            alice
                .conformance_pending_work_snapshot(&group_id)
                .unwrap()
                .unresolved_convergence_inputs
                > 0
        );
        #[cfg(feature = "test-conformance-snapshot")]
        assert!(
            alice
                .conformance_structural_progress_snapshot(&group_id)
                .unwrap()
                .runnable_work
                > 0
        );
        let runnable = storage.get_group(&group_id).unwrap();
        for terminal in [false, true] {
            let mut blocked = runnable.clone();
            blocked.removed = terminal;
            blocked.unrecoverable = !terminal;
            storage.put_group(&blocked).unwrap();
            assert_eq!(
                alice
                    .prepare_convergence_cutoff_delay_ms(&group_id)
                    .unwrap(),
                None,
                "terminal and unrecoverable copies must not arm replay"
            );
            #[cfg(feature = "test-conformance-snapshot")]
            assert_eq!(
                alice
                    .conformance_structural_progress_snapshot(&group_id)
                    .unwrap()
                    .runnable_work,
                0,
                "diagnostics must not bypass the terminal/unrecoverable replay gate"
            );
        }
        storage.put_group(&runnable).unwrap();
        assert_eq!(
            alice
                .prepare_convergence_cutoff_delay_ms(&group_id)
                .unwrap(),
            Some(0),
            "a temporary gate must not consume the retained replay marker"
        );
        assert_ne!(
            storage.get_message(&msg.id).unwrap().state,
            MessageState::Processed
        );
        let SendResult::GroupEvolution {
            pending: next_pending,
            ..
        } = alice
            .send(SendIntent::UpdateGroupData {
                group_id: group_id.clone(),
                name: Some("another publication".into()),
                description: None,
            })
            .unwrap()
        else {
            panic!("application-only replay must allow a new commit");
        };
        assert_eq!(
            alice
                .prepare_convergence_cutoff_delay_ms(&group_id)
                .unwrap(),
            None,
            "retained replay cannot run during pending publication"
        );
        #[cfg(feature = "test-conformance-snapshot")]
        assert_eq!(
            alice
                .conformance_structural_progress_snapshot(&group_id)
                .unwrap()
                .runnable_work,
            0,
            "diagnostics must not bypass the pending-publication replay gate"
        );
        fault.replay.arm(1);
        alice.confirm_published(next_pending).unwrap();
        alice.drain_events();
        assert_eq!(
            alice
                .prepare_convergence_cutoff_delay_ms(&group_id)
                .unwrap(),
            Some(0)
        );
        fault.replay.arm(1);
        // Only advance work that the real worker readiness query admits.
        let retry_error = advance_replay(&mut alice, &group_id, mode, 1_000).unwrap_err();
        assert!(retry_error.is_transient());
        assert!(
            matches!(retry_error, EngineError::Storage(StorageError::Busy(ref reason)) if reason == "injected post-confirm replay read"),
            "{retry_error:?}"
        );
        assert!(alice.drain_pending_convergence_groups().contains(&group_id));
        assert_eq!(
            alice
                .prepare_convergence_cutoff_delay_ms(&group_id)
                .unwrap(),
            Some(0),
            "worker readiness must retain replay after the notification is drained"
        );
        assert_ne!(
            storage.get_message(&msg.id).unwrap().state,
            MessageState::Processed
        );
        assert!(alice.drain_events().is_empty());
        let mut replay_events = Vec::new();
        let mut turns = 0;
        // Drain and Inputs bound each turn by real elapsed time as well as rows,
        // so a slow runner admits fewer rows per turn. Bound the loop by work,
        // not speed: an admitted turn completes at least one row, so one turn
        // per retained row suffices. A wall-budget turn whose deadline expires
        // before replay admission yields with no row; tolerate a few of those.
        const MAX_EMPTY_TURNS: usize = 16;
        let mut empty_turns = 0;
        let mut delayed_turns = 0;
        for _ in 0..retained_ids.len() + MAX_EMPTY_TURNS {
            let delayed_preparation =
                delayed_turns < 2 && !matches!(mode, Advance::DeterministicInputs);
            if delayed_preparation {
                fault.replay_delay.arm(1);
            }
            assert_eq!(
                alice
                    .prepare_convergence_cutoff_delay_ms(&group_id)
                    .unwrap(),
                Some(0)
            );
            advance_replay(&mut alice, &group_id, mode, 1_000).unwrap();
            turns += 1;
            let events = alice.drain_events();
            let delivered = events
                .iter()
                .filter(|event| {
                    matches!(event,
                GroupEvent::MessageReceived { sender, .. } if sender == &bob.self_id())
                })
                .count();
            assert!(
                delivered <= 64,
                "one background turn exceeded its shared row allowance: {delivered}"
            );
            if delivered == 0 {
                assert!(
                    !matches!(mode, Advance::DeterministicInputs),
                    "without a wall-time budget, every turn must make progress"
                );
                empty_turns += 1;
                assert!(
                    empty_turns <= MAX_EMPTY_TURNS,
                    "background replay repeatedly yielded before admitting a row"
                );
            } else if delayed_preparation {
                delayed_turns += 1;
                assert_eq!(
                    delivered, 1,
                    "slow preparation must allow one complete row, then yield"
                );
            }
            replay_events.extend(events);
            if retained_ids
                .iter()
                .all(|id| storage.get_message(id).unwrap().state == MessageState::Processed)
            {
                break;
            }
            if matches!(mode, Advance::DeterministicInputs) {
                assert_eq!(
                    delivered, 64,
                    "without a wall-time budget, only the row allowance yields"
                );
            }
            assert!(
                alice.drain_pending_convergence_groups().contains(&group_id),
                "yield must rearm retry scheduling"
            );
            clock.advance_ms(1_000);
        }
        assert!(
            turns >= 2,
            "96 retained messages must require multiple background turns"
        );
        if !matches!(mode, Advance::DeterministicInputs) {
            assert_eq!(delayed_turns, 2, "both slow preparations must admit a row");
        }
        assert!(
            retained_ids
                .iter()
                .all(|id| storage.get_message(id).unwrap().state == MessageState::Processed)
        );
        assert_eq!(
            replay_events
                .iter()
                .filter(|event| matches!(
                    event, GroupEvent::MessageReceived { sender, .. } if sender == &bob.self_id()
                ))
                .count(),
            96
        );
        let mut delivered_apps = replay_events
            .iter()
            .filter_map(|event| match event {
                GroupEvent::MessageReceived {
                    sender, payload, ..
                } if sender == &bob.self_id() => {
                    Some(cgka_traits::app_event::MarmotAppEvent::decode(payload).unwrap())
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        delivered_apps.sort_by(|a, b| a.id.cmp(&b.id));
        expected_apps.sort_by(|a, b| a.id.cmp(&b.id));
        assert_eq!(
            delivered_apps, expected_apps,
            "all 96 caller events must replay exactly once"
        );
        assert!(!replay_events.iter().any(|event| matches!(
            event,
            GroupEvent::GroupStateChanged {
                change: GroupStateChange::GroupRenamed { .. },
                ..
            }
        )));
        assert!(matches!(
            alice.confirm_published(pending),
            Err(EngineError::UnknownPending)
        ));
        assert_eq!(
            alice
                .prepare_convergence_cutoff_delay_ms(&group_id)
                .unwrap(),
            None,
            "successful replay disarms scheduling"
        );
        assert!(
            !alice.has_pending_convergence_inputs(&group_id).unwrap(),
            "application-only replay is not an outbound ambiguity gate"
        );
        // Successful replay clears the marker, so a later advance does not scan
        // raw input again just because this group once had a replay failure.
        fault.replay.arm(1);
        advance_replay(&mut alice, &group_id, mode, 5_000).unwrap();
        assert!(alice.drain_events().is_empty());
    }
}

// ── Retained app messages across a temporary non-stable state ────────────────

#[test]
fn rejoin_retries_failed_replay() {
    use cgka_traits::engine::GroupEvent;
    use cgka_traits::ingest::LocalIngestState;

    enum Route {
        Direct,
        Inbox,
        RetainedOffer,
    }
    for route in [Route::Direct, Route::Inbox, Route::RetainedOffer] {
        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let fault = ConfirmationFault::default();
        let mut alice = EngineBuilder::new(FaultStorage {
            inner: storage.clone(),
            message_rows: Arc::default(),
            fault: ProcessedFault::default(),
            lifecycle_fault: ProcessedFault::default(),
            disband_request_fault: ProcessedFault::default(),
            queued_intent_list_fault: ProcessedFault::default(),
            confirmation_fault: fault.clone(),
        })
        .legacy_compatibility_profile()
        .identity(pad32(b"rejoin-alice"))
        .account_identity_proof_signer(proof_signer(b"rejoin-alice"))
        .feature_registry(registry_with_reactions())
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
        let mut bob = build(b"rejoin-bob");
        let group_id = group_with_bob(&mut bob, &mut alice);
        let SendResult::GroupEvolution {
            mut msg, pending, ..
        } = bob
            .send(SendIntent::RemoveMembers {
                group_id: group_id.clone(),
                members: vec![alice.self_id()],
            })
            .unwrap()
        else {
            panic!("removal stages a commit");
        };
        bob.confirm_published(pending).unwrap();
        msg.envelope = TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        };
        let removal = msg;

        let key_package = alice.fresh_key_package().unwrap();
        let SendResult::GroupEvolution {
            welcomes, pending, ..
        } = bob
            .send(SendIntent::Invite {
                group_id: group_id.clone(),
                key_packages: vec![key_package],
                initial_admins: vec![],
            })
            .unwrap()
        else {
            panic!("reinvite stages a Welcome");
        };
        let mut welcomes = seal_and_bind(&mut bob, &welcomes);
        bob.confirm_published(pending).unwrap();
        let welcome = welcomes.remove(0);
        if matches!(route, Route::RetainedOffer) {
            assert!(matches!(
                ingest_raw(&mut alice, welcome.clone()).unwrap(),
                IngestOutcome::LocalState {
                    state: LocalIngestState::RejoinConfirmationRequired
                }
            ));
        }
        alice.ingest(removal).unwrap();
        alice
            .converge_stored_openmls_messages_at(&group_id, 1_000_000)
            .unwrap();
        assert!(storage.get_group(&group_id).unwrap().removed);

        let payload = app_payload_for(&bob, "retained until replacement replay heals");
        let SendResult::ApplicationMessage { mut msg, .. } = bob
            .send(SendIntent::AppMessage {
                group_id: group_id.clone(),
                payload: payload.clone(),
                expected_epoch: None,
                only_to_members: None,
            })
            .unwrap()
        else {
            panic!("peer application message");
        };
        msg.envelope = TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        };
        alice.ingest(msg.clone()).unwrap();
        let retained = storage.get_message(&msg.id).unwrap();
        assert_eq!(retained.state, MessageState::Retryable);
        alice.drain_events();

        fault.replay.arm(2);
        match route {
            Route::Direct => assert_eq!(join_raw(&mut alice, welcome).unwrap(), group_id),
            Route::Inbox => {
                let welcome_id = welcome.id.clone();
                assert!(matches!(
                    ingest_raw(&mut alice, welcome).unwrap(),
                    IngestOutcome::Processed
                ));
                assert_eq!(
                    storage.get_message(&welcome_id).unwrap().state,
                    MessageState::Processed
                );
            }
            Route::RetainedOffer => {
                let mut retry = alice.rejoin_retry().unwrap();
                let offer = retry.next_offer().unwrap().unwrap();
                let unsealed = raw_unseal(offer.welcome());
                assert!(offer.apply(Ok(unsealed)).unwrap());
                assert!(retry.next_offer().unwrap().is_none());
            }
        }
        assert!(!storage.get_group(&group_id).unwrap().removed);
        assert_eq!(
            alice.epoch(&group_id).unwrap(),
            bob.epoch(&group_id).unwrap()
        );
        assert!(alice.drain_events().iter().any(|event| matches!(event,
        GroupEvent::GroupJoined { group_id: joined, .. } if joined == &group_id)));
        assert_eq!(storage.get_message(&msg.id).unwrap(), retained);
        assert!(alice.drain_pending_convergence_groups().contains(&group_id));
        assert_eq!(
            alice
                .prepare_convergence_cutoff_delay_ms(&group_id)
                .unwrap(),
            Some(0)
        );

        let error = alice.advance_convergence(&group_id).unwrap_err();
        assert!(
            matches!(&error, EngineError::Storage(StorageError::Busy(reason))
        if reason == "injected post-confirm replay read")
        );
        assert_eq!(storage.get_message(&msg.id).unwrap(), retained);
        assert!(alice.drain_pending_convergence_groups().contains(&group_id));
        assert_eq!(
            alice
                .prepare_convergence_cutoff_delay_ms(&group_id)
                .unwrap(),
            Some(0)
        );

        alice.advance_convergence(&group_id).unwrap();
        let received: Vec<_> = alice
            .drain_events()
            .into_iter()
            .filter_map(|event| match event {
                GroupEvent::MessageReceived {
                    sender, payload, ..
                } => Some((sender, payload)),
                _ => None,
            })
            .collect();
        assert_eq!(received, vec![(bob.self_id(), payload)]);
        assert_eq!(
            storage.get_message(&msg.id).unwrap().state,
            MessageState::Processed
        );
        assert_eq!(
            alice
                .prepare_convergence_cutoff_delay_ms(&group_id)
                .unwrap(),
            None
        );
        alice.advance_convergence(&group_id).unwrap();
        assert!(alice.drain_events().is_empty());
    }
}

/// A chat payload the engine's app-payload validation accepts from `engine`.
fn app_payload_for(engine: &impl CgkaEngine, body: &str) -> Vec<u8> {
    cgka_traits::app_event::MarmotAppEvent::new(
        hex::encode(engine.self_id().as_slice()),
        1_700_000_000,
        cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        body.to_string(),
    )
    .encode()
    .expect("test app event encodes")
}

fn group_with_bob(
    alice: &mut Engine<impl StorageProvider + 'static>,
    bob: &mut Engine<impl StorageProvider + 'static>,
) -> cgka_traits::types::GroupId {
    let bob_kp = bob.fresh_key_package().unwrap();
    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "retained".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::GroupCreated { pending, welcomes } = created else {
        panic!("expected a staged group creation")
    };
    let welcomes = seal_and_bind(alice, &welcomes);
    alice.confirm_published(pending).unwrap();
    for welcome in welcomes {
        join_raw(bob, welcome).unwrap();
    }
    group_id
}

#[test]
fn epoch_pinned_app_message_is_refused_rather_than_retained_while_a_publish_is_pending() {
    // Retention re-encrypts at drain time. An encrypted-media `imeta`
    // reference is bound to the epoch that produced its ciphertext (recipients
    // derive the media key from the delivering message's epoch), so retaining
    // it would ship an attachment nobody can decrypt. A pinned send must be
    // refused with a typed answer and leave nothing behind.
    let mut alice = build(b"alice");
    let mut bob = build(b"bob");
    let group_id = group_with_bob(&mut alice, &mut bob);
    let pin = alice.epoch_pin(&group_id).unwrap();
    let pinned_epoch = pin.epoch;
    assert_eq!(pinned_epoch, alice.epoch(&group_id).unwrap());

    let SendResult::GroupEvolution { pending, .. } = alice
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .unwrap()
    else {
        panic!("self-update stages a group evolution")
    };
    // While the commit is pending, the pin names the commit's epoch, whose
    // secrets the group context exports.
    let staged = alice.epoch_pin(&group_id).unwrap();
    assert_eq!(staged.epoch.0, pinned_epoch.0 + 1);

    let payload = app_payload_for(&alice, "media bound to the pre-commit epoch");
    let refused = alice.send(SendIntent::AppMessage {
        group_id: group_id.clone(),
        payload,
        expected_epoch: Some(pin),
        only_to_members: None,
    });
    assert!(
        matches!(
            refused,
            Err(EngineError::AppMessageEpochUnsettled { expected }) if expected == pinned_epoch
        ),
        "a pinned message must be refused while the epoch is unsettled, got {refused:?}"
    );

    // Nothing was retained: once the publish resolves and the group advances,
    // the drain has nothing to regenerate.
    alice.confirm_published(pending).unwrap();
    assert_eq!(alice.epoch(&group_id).unwrap().0, pinned_epoch.0 + 1);
    let drained = alice.advance_convergence(&group_id).unwrap();
    assert!(
        drained.is_empty(),
        "a refused pinned message must not be retained, got {drained:?}"
    );

    // The refusal left the group usable: a message pinned to the settled
    // epoch encrypts under exactly that epoch.
    let settled = alice.epoch_pin(&group_id).unwrap();
    assert_eq!(
        settled, staged,
        "a pin read while the commit was pending must match once it merges"
    );
    let settled_epoch = settled.epoch;
    let payload = app_payload_for(&alice, "re-derived for the new epoch");
    let sent = alice
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload,
            expected_epoch: Some(settled),
            only_to_members: None,
        })
        .unwrap();
    assert!(
        matches!(
            sent,
            SendResult::ApplicationMessage { source_epoch, .. } if source_epoch == settled_epoch
        ),
        "{sent:?}"
    );
}

#[test]
fn epoch_pinned_app_message_is_refused_when_the_send_folds_a_retained_commit() {
    // The other way the epoch moves under a send: `send` settles retained peer
    // commits before preparing the message. An unpinned message simply
    // encrypts under the new epoch — that is the point of folding. A pinned
    // one must be refused at encryption time, after the fold, naming both
    // epochs, and must leave the group intact for the next send.
    let bob_clock = ManualConvergenceClock::new(1_000, 10_000);
    let mut alice = build(b"alice");
    let mut bob = build_with_clock(b"bob", bob_clock.clone());
    let group_id = group_with_bob(&mut alice, &mut bob);
    let pin = bob.epoch_pin(&group_id).unwrap();
    let pinned_epoch = pin.epoch;

    let SendResult::GroupEvolution {
        msg: commit,
        pending,
        ..
    } = alice
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .unwrap()
    else {
        panic!("self-update stages a group evolution")
    };
    alice.confirm_published(pending).unwrap();

    // Bob holds the commit but has not applied it: it waits out the
    // settlement window as retained convergence input.
    bob.ingest(commit).unwrap();
    assert_eq!(bob.epoch(&group_id).unwrap(), pinned_epoch);
    bob_clock.advance_ms(1_000);

    let payload = app_payload_for(&bob, "media bound to the epoch bob still sees");
    let refused = bob.send(SendIntent::AppMessage {
        group_id: group_id.clone(),
        payload,
        expected_epoch: Some(pin),
        only_to_members: None,
    });
    let folded_epoch = bob.epoch(&group_id).unwrap();
    assert_eq!(
        folded_epoch.0,
        pinned_epoch.0 + 1,
        "the send must have folded the retained commit before preparing"
    );
    assert!(
        matches!(
            refused,
            Err(EngineError::AppMessageEpochMismatch { expected, current })
                if expected == pinned_epoch && current == folded_epoch
        ),
        "expected an epoch mismatch naming both epochs, got {refused:?}"
    );

    // The early return handed the MLS state back untouched: an unpinned
    // message goes out under the folded epoch.
    let payload = app_payload_for(&bob, "ordinary message after the fold");
    let sent = bob
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload,
            expected_epoch: None,
            only_to_members: None,
        })
        .unwrap();
    assert!(
        matches!(
            sent,
            SendResult::ApplicationMessage { source_epoch, .. } if source_epoch == folded_epoch
        ),
        "{sent:?}"
    );
}

#[test]
fn epoch_pinned_app_message_is_refused_when_the_send_selects_a_rival_at_the_same_epoch() {
    // The fold can also leave the epoch number where it was: a retained rival
    // commit from the same source epoch wins branch selection inside the
    // send's own preflight and replaces this device's commit. The group is
    // still at the pinned number, on another branch whose key schedule the
    // pinned payload was not bound to. The pin's identity must refuse it.
    let (winner_id, loser_id) = if pad32(b"same-epoch-a") < pad32(b"same-epoch-b") {
        (b"same-epoch-a".as_slice(), b"same-epoch-b".as_slice())
    } else {
        (b"same-epoch-b".as_slice(), b"same-epoch-a".as_slice())
    };
    let loser_clock = ManualConvergenceClock::new(1_000, 10_000);
    let mut winner = build_with_clock(winner_id, ManualConvergenceClock::new(1_000, 10_000));
    let mut loser = build_with_clock(loser_id, loser_clock.clone());
    let mut carol = build(b"same-epoch-carol");
    let mut dave = build(b"same-epoch-dave");

    let loser_kp = loser.fresh_key_package().unwrap();
    let (group_id, created) = winner
        .create_group(CreateGroupRequest {
            name: "same-epoch rival".into(),
            description: String::new(),
            members: vec![loser_kp],
            required_features: vec![],
            app_components: vec![],
            // Both commits below are privileged, so they order by committer
            // identity and the winner's sorts first.
            initial_admins: vec![loser.self_id()],
        })
        .unwrap();
    let SendResult::GroupCreated { pending, welcomes } = created else {
        panic!("expected a staged group creation")
    };
    let welcomes = seal_and_bind(&mut winner, &welcomes);
    winner.confirm_published(pending).unwrap();
    for welcome in welcomes {
        join_raw(&mut loser, welcome).unwrap();
    }
    let source_epoch = loser.epoch(&group_id).unwrap();

    let invite = |engine: &mut _, key_package| {
        let SendResult::GroupEvolution { msg, pending, .. } = CgkaEngine::send(
            engine,
            SendIntent::Invite {
                group_id: group_id.clone(),
                key_packages: vec![key_package],
                initial_admins: vec![],
            },
        )
        .unwrap() else {
            panic!("an invite stages a group evolution")
        };
        CgkaEngine::confirm_published(engine, pending).unwrap();
        msg
    };
    let carol_kp = carol.fresh_key_package().unwrap();
    let dave_kp = dave.fresh_key_package().unwrap();
    invite(&mut loser, carol_kp);
    let rival = invite(&mut winner, dave_kp);

    // The loser pins the epoch its own commit reached, then holds the rival
    // as retained convergence input.
    let pin = loser.epoch_pin(&group_id).unwrap();
    assert_eq!(pin.epoch.0, source_epoch.0 + 1);
    assert_ne!(
        pin,
        winner.epoch_pin(&group_id).unwrap(),
        "two branches at one epoch number must not share a pin"
    );
    loser.ingest(rival).unwrap();
    assert_eq!(loser.epoch_pin(&group_id).unwrap(), pin);
    loser_clock.advance_ms(1_000);

    let payload = app_payload_for(&loser, "media bound to the losing branch");
    let refused = loser.send(SendIntent::AppMessage {
        group_id: group_id.clone(),
        payload,
        expected_epoch: Some(pin),
        only_to_members: None,
    });
    let selected = loser.epoch_pin(&group_id).unwrap();
    assert_eq!(
        selected,
        winner.epoch_pin(&group_id).unwrap(),
        "the send must have selected the rival branch before preparing"
    );
    assert_eq!(selected.epoch, pin.epoch);
    assert!(
        matches!(
            refused,
            Err(EngineError::AppMessageEpochMismatch { expected, current })
                if expected == pin.epoch && current == pin.epoch
        ),
        "expected a same-number epoch mismatch, got {refused:?}"
    );

    // Nothing was prepared: a message pinned to the selected branch goes out
    // under it.
    let payload = app_payload_for(&loser, "re-derived for the selected branch");
    let sent = loser
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload,
            expected_epoch: Some(selected),
            only_to_members: None,
        })
        .unwrap();
    assert!(
        matches!(
            sent,
            SendResult::ApplicationMessage { source_epoch, .. } if source_epoch == selected.epoch
        ),
        "{sent:?}"
    );
}

#[test]
fn retained_app_message_encrypts_under_the_drain_time_epoch() {
    // The whole point of retaining an *intent* rather than ciphertext: the
    // group's epoch can advance while the message waits. If the engine froze
    // the wire bytes at queue time, the message would be sealed under the
    // pre-commit epoch and every recipient that already applied the commit
    // would have to reach back through its retained history to read it.
    let bob_clock = ManualConvergenceClock::new(1_000, 10_000);
    let mut alice = build(b"alice");
    let mut bob = build_with_clock(b"bob", bob_clock.clone());
    let group_id = group_with_bob(&mut alice, &mut bob);
    let queue_time_epoch = alice.epoch(&group_id).unwrap();

    let SendResult::GroupEvolution {
        msg: commit,
        pending,
        ..
    } = alice
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .unwrap()
    else {
        panic!("self-update stages a group evolution")
    };

    let payload = app_payload_for(&alice, "written before the epoch moved");
    let expected = cgka_traits::app_event::MarmotAppEvent::decode(&payload).unwrap();
    assert!(matches!(
        alice
            .send(SendIntent::AppMessage {
                group_id: group_id.clone(),
                payload,
                expected_epoch: None,
                only_to_members: None,
            })
            .unwrap(),
        SendResult::Queued { .. }
    ));

    // The publish finally lands and the group advances while the message waits.
    alice.confirm_published(pending).unwrap();
    let drain_time_epoch = alice.epoch(&group_id).unwrap();
    assert_eq!(
        drain_time_epoch.0,
        queue_time_epoch.0 + 1,
        "the confirmed self-update must advance the epoch while the message waited"
    );

    let mut drained = alice.advance_convergence(&group_id).unwrap();
    assert_eq!(
        drained.len(),
        1,
        "expected exactly the retained message, got {drained:?}"
    );
    let SendResult::ApplicationMessage {
        msg, source_epoch, ..
    } = drained.remove(0)
    else {
        panic!("a retained app-message intent drains as an application message")
    };
    assert_eq!(
        source_epoch, drain_time_epoch,
        "the retained intent must be encrypted under the epoch it drains at, not the one it was queued at"
    );

    // And that is not bookkeeping: bob, who has applied the commit and is
    // therefore *at* the drain-time epoch, decrypts it.
    bob.ingest(commit).unwrap();
    bob_clock.advance_ms(1_000);
    bob.advance_convergence(&group_id).unwrap();
    assert_eq!(
        bob.epoch(&group_id).unwrap(),
        drain_time_epoch,
        "bob must have applied the self-update before reading the retained message"
    );
    let outcome = bob.ingest(msg).unwrap();
    assert!(
        matches!(outcome, IngestOutcome::Processed),
        "bob at the drain-time epoch must decrypt the retained message; got {outcome:?}"
    );
    let delivered = bob
        .drain_events()
        .into_iter()
        .filter_map(|event| match event {
            cgka_traits::engine::GroupEvent::MessageReceived {
                group_id: gid,
                sender,
                epoch,
                payload,
                ..
            } => {
                assert_eq!(gid, group_id);
                assert_eq!(sender, alice.self_id());
                assert_eq!(epoch, drain_time_epoch);
                Some(cgka_traits::app_event::MarmotAppEvent::decode(&payload).unwrap())
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        delivered,
        vec![expected],
        "the exact caller event drains once"
    );
}

#[test]
fn resolving_a_publish_schedules_the_drain_for_retained_app_messages() {
    // Retention is only half a fix. Nothing in the engine drains itself: the
    // runtime drains the groups the engine reports through
    // `drain_pending_convergence_groups`. If a publish outcome does not put the
    // group on that list, a retained message sits until some unrelated event
    // happens to schedule the group — which is exactly the "message never
    // sent" symptom retention was meant to remove.
    for resolve_by_confirming in [true, false] {
        let mut alice = build(b"alice");
        let mut bob = build(b"bob");
        let group_id = group_with_bob(&mut alice, &mut bob);

        let SendResult::GroupEvolution { pending, .. } = alice
            .send(SendIntent::SelfUpdate {
                group_id: group_id.clone(),
            })
            .unwrap()
        else {
            panic!("self-update stages a group evolution")
        };
        let payload = app_payload_for(&alice, "retained across the publish");
        assert!(matches!(
            alice
                .send(SendIntent::AppMessage {
                    group_id: group_id.clone(),
                    payload,
                    expected_epoch: None,
                    only_to_members: None,
                })
                .unwrap(),
            SendResult::Queued { .. }
        ));
        // Staging and retention alone must not claim the group is drainable —
        // it is still PendingPublish, so a drain now would do nothing and burn
        // the schedule.
        assert!(
            !alice.drain_pending_convergence_groups().contains(&group_id),
            "a group awaiting a publish outcome is not drainable yet"
        );

        if resolve_by_confirming {
            alice.confirm_published(pending).unwrap();
        } else {
            alice.publish_failed(pending).unwrap();
        }

        assert!(
            alice.drain_pending_convergence_groups().contains(&group_id),
            "resolving the publish (confirmed = {resolve_by_confirming}) must schedule the drain \
             for the retained app message"
        );
    }
}

#[test]
fn an_unreadable_intent_queue_still_schedules_the_drain() {
    // The drain scheduling above is driven by a read of the durable intent
    // queue, and that read can fail transiently. A failed read cannot prove
    // the queue is empty — and no other trigger exists in a running process,
    // so a group skipped here holds its retained payload until unrelated
    // traffic touches it or the process restarts. Unknown must therefore be
    // treated as retained.
    for resolve_by_confirming in [true, false] {
        let inner = SqliteAccountStorage::in_memory_for_test().unwrap();
        let queued_intent_list_fault = ProcessedFault::default();
        let mut alice = EngineBuilder::new(FaultStorage {
            message_rows: Arc::default(),
            inner,
            fault: ProcessedFault::default(),
            lifecycle_fault: ProcessedFault::default(),
            disband_request_fault: ProcessedFault::default(),
            queued_intent_list_fault: queued_intent_list_fault.clone(),
            confirmation_fault: ConfirmationFault::default(),
        })
        .legacy_compatibility_profile()
        .identity(pad32(b"alice"))
        .account_identity_proof_signer(proof_signer(b"alice"))
        .feature_registry(registry_with_reactions())
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
        let mut bob = build(b"bob");
        let group_id = group_with_bob(&mut alice, &mut bob);

        let SendResult::GroupEvolution { pending, .. } = alice
            .send(SendIntent::SelfUpdate {
                group_id: group_id.clone(),
            })
            .unwrap()
        else {
            panic!("self-update stages a group evolution")
        };
        let payload = app_payload_for(&alice, "retained behind a locked queue read");
        assert!(matches!(
            alice
                .send(SendIntent::AppMessage {
                    group_id: group_id.clone(),
                    payload,
                    expected_epoch: None,
                    only_to_members: None,
                })
                .unwrap(),
            SendResult::Queued { .. }
        ));
        // Clear anything the setup scheduled, so the assertion below can only
        // observe a schedule the publish outcome itself made.
        let _ = alice.drain_pending_convergence_groups();

        // Arm only after the send: queueing the intent reads the queue too.
        queued_intent_list_fault.arm(1);
        if resolve_by_confirming {
            alice
                .confirm_published(pending)
                .expect("a failed retained-intent read must not fail a durable confirm");
        } else {
            alice
                .publish_failed(pending)
                .expect("a failed retained-intent read must not fail a durable rollback");
        }

        assert!(
            alice.drain_pending_convergence_groups().contains(&group_id),
            "an unreadable intent queue (confirmed = {resolve_by_confirming}) must schedule the \
             drain anyway; nothing else will"
        );
    }
}

#[test]
fn an_unreadable_intent_queue_at_pass_close_still_rearms_and_drains() {
    let inner = SqliteAccountStorage::in_memory_for_test().unwrap();
    let queued_intent_list_fault = ProcessedFault::default();
    let clock = ManualConvergenceClock::new(1_000, 10_000);
    let mut alice = EngineBuilder::new(FaultStorage {
        message_rows: Arc::default(),
        inner,
        fault: ProcessedFault::default(),
        lifecycle_fault: ProcessedFault::default(),
        disband_request_fault: ProcessedFault::default(),
        queued_intent_list_fault: queued_intent_list_fault.clone(),
        confirmation_fault: ConfirmationFault::default(),
    })
    .legacy_compatibility_profile()
    .identity(pad32(b"alice-pass-close"))
    .account_identity_proof_signer(proof_signer(b"alice-pass-close"))
    .feature_registry(registry_with_reactions())
    .peeler(Box::new(MockPeeler))
    .convergence_clock(Arc::new(clock.clone()))
    .build()
    .unwrap();
    let mut bob = build(b"bob-pass-close");
    let group_id = group_with_bob(&mut alice, &mut bob);

    let SendResult::GroupEvolution {
        msg: commit,
        pending,
        ..
    } = bob
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .unwrap()
    else {
        panic!("self-update stages a group evolution")
    };
    bob.confirm_published(pending).unwrap();
    assert!(matches!(
        alice.ingest(commit).unwrap(),
        IngestOutcome::Buffered { .. }
    ));

    let queued = alice
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&alice, "retained across a locked pass-close read"),
            expected_epoch: None,
            only_to_members: None,
        })
        .unwrap();
    assert!(matches!(queued, SendResult::Queued { .. }));
    assert!(
        alice.drain_pending_convergence_groups().contains(&group_id),
        "queueing the retained intent must arm the first drain"
    );

    clock.advance_ms(1_500);
    queued_intent_list_fault.arm(1);
    assert!(
        alice
            .advance_convergence_inputs_until_settled(&group_id, 2_500)
            .expect("a failed post-close queue read must not fail a durable convergence apply"),
        "the pass must settle despite the injected queue-read failure"
    );
    assert!(
        alice.drain_pending_convergence_groups().contains(&group_id),
        "an unreadable queue at pass close must conservatively re-arm the drain"
    );

    let drained = alice
        .converge_and_drain_queued_outbound_intents(&group_id, 2_500)
        .expect("the successful retry must release the retained intent");
    assert_eq!(
        drained.len(),
        1,
        "the re-armed retry must publish the retained intent"
    );
}

#[test]
fn queued_outbound_intents_are_capped_per_group_while_a_publish_stays_unresolved() {
    // Retention has no deadline, and that is deliberate: a publication whose
    // exposure is ambiguous must never be rolled back. So the state that holds
    // the queue can hold forever — modelled here by staging a publication and
    // never resolving it, exactly as the engine sees an ambiguous publish for
    // which neither `confirm_published` nor `publish_failed` is ever called.
    // Without a cap, a sender looping into that group grows the durable store
    // without bound while every call still reports `Queued`.
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut alice = build_engine_with_storage(b"alice", storage.clone());
    let mut bob = build(b"bob");
    let group_id = group_with_bob(&mut alice, &mut bob);

    let SendResult::GroupEvolution { pending, .. } = alice
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .unwrap()
    else {
        panic!("self-update stages a group evolution")
    };
    // The precondition the cap exists for, stated rather than inferred: the
    // group owes a publish outcome, so it is not drainable and nothing below
    // will release the queue. `Queued` alone would not prove this — a `Stable`
    // group with unsettled convergence input answers `Queued` too.
    assert!(
        !alice.drain_pending_convergence_groups().contains(&group_id),
        "the staged publication must still be unresolved while the queue fills"
    );

    // Up to the cap, every send is accepted and retained.
    for i in 0..MAX_QUEUED_OUTBOUND_INTENTS_PER_GROUP {
        let payload = app_payload_for(&alice, &format!("retained {i}"));
        let queued = alice
            .send(SendIntent::AppMessage {
                group_id: group_id.clone(),
                payload,
                expected_epoch: None,
                only_to_members: None,
            })
            .unwrap_or_else(|error| panic!("send {i} below the cap must be retained: {error:?}"));
        assert!(
            matches!(queued, SendResult::Queued { .. }),
            "send {i} below the cap must be retained, got {queued:?}"
        );
    }

    let (other_group, created) = alice
        .create_group(CreateGroupRequest {
            name: "independent capacity".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::GroupCreated {
        pending: create_pending,
        ..
    } = created
    else {
        panic!("independent create")
    };
    alice.confirm_published(create_pending).unwrap();
    let (_, other_pending) = evolution(
        alice
            .send(SendIntent::SelfUpdate {
                group_id: other_group.clone(),
            })
            .unwrap(),
    );
    let other_send = alice
        .send(SendIntent::AppMessage {
            group_id: other_group.clone(),
            payload: app_payload_for(&alice, "independent retained event"),
            expected_epoch: None,
            only_to_members: None,
        })
        .unwrap();
    assert!(
        matches!(other_send, SendResult::Queued { ref group_id, .. } if group_id == &other_group),
        "a full group must not spend another group's capacity"
    );
    assert_eq!(
        storage
            .list_queued_outbound_intents(&other_group)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        storage
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .len(),
        MAX_QUEUED_OUTBOUND_INTENTS_PER_GROUP
    );
    alice.publish_failed(other_pending).unwrap();

    // One past it, the caller is told the message was not accepted.
    let payload = app_payload_for(&alice, "one past the cap");
    let refused = alice
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload,
            expected_epoch: None,
            only_to_members: None,
        })
        .expect_err("a send past the retention cap must be refused, not silently retained");
    assert!(
        matches!(
            &refused,
            EngineError::QueuedOutboundAtCapacity { group_id: refused_group }
                if refused_group == &group_id
        ),
        "expected a typed capacity refusal naming the group, got {refused:?}"
    );
    // Not transient: `is_transient` drives automatic retry loops, and this
    // condition cannot clear until the group resolves.
    assert!(
        !refused.is_transient(),
        "a full retention queue must not be retried automatically"
    );
    assert_eq!(
        storage
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .len(),
        MAX_QUEUED_OUTBOUND_INTENTS_PER_GROUP,
        "the refusal must persist nothing and disturb nothing already retained"
    );

    // The cap refuses new work without endangering work already accepted: once
    // the publication resolves, the whole retained backlog drains at the
    // post-resolution epoch and the group accepts sends again.
    alice.confirm_published(pending).unwrap();
    let drain_time_epoch = alice.epoch(&group_id).unwrap();
    let drained = alice.advance_convergence(&group_id).unwrap();
    assert_eq!(
        drained.len(),
        MAX_QUEUED_OUTBOUND_INTENTS_PER_GROUP,
        "every retained intent must drain"
    );
    for result in drained {
        let SendResult::ApplicationMessage {
            msg, source_epoch, ..
        } = result
        else {
            panic!("retained app-message intents drain as application messages, got {result:?}")
        };
        assert_eq!(
            source_epoch, drain_time_epoch,
            "a retained intent must be encrypted under the epoch it drains at"
        );
        // Capacity is reclaimed the same way it is anywhere else: the caller
        // reports that the regenerated message reached the transport. Until
        // then the row is still owed a delivery, so it still occupies the cap.
        let (_, intent_id) = alice
            .regenerated_queued_intent_for_message(&msg.id)
            .expect("a drained retained intent must be attributable to its durable row");
        alice.confirm_queued_outbound_intent(&intent_id).unwrap();
        assert!(
            alice
                .regenerated_queued_intent_for_message(&msg.id)
                .is_none(),
            "confirmation must clear the regenerated-intent association"
        );
    }
    assert!(
        storage
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .is_empty(),
        "confirming every drained publication must clear the retention queue"
    );

    let payload = app_payload_for(&alice, "after the group recovered");
    let sent = alice
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload,
            expected_epoch: None,
            only_to_members: None,
        })
        .expect("a recovered group must accept sends again");
    assert!(
        matches!(sent, SendResult::ApplicationMessage { .. }),
        "expected a direct send once the group is stable again, got {sent:?}"
    );
}

/// mdk#2332: a drained queued message is in flight while this engine's drain
/// holds it or a stored message fanout names it, and owed otherwise. Memory
/// covers a drained message until the host stores its fanout; the stored name
/// covers every later pass, after a retry clears memory and after a restart.
/// A message memory alone held is owed again after a restart: no fanout means
/// the host never staged it. A rolled-back commit's fanout names no message,
/// so the intent it names is owed too.
#[test]
fn a_queued_message_is_in_flight_while_its_drain_or_stored_fanout_holds_it() {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut alice = build_engine_with_storage(b"alice", storage.clone());
    let mut bob = build(b"bob");
    let group_id = group_with_bob(&mut alice, &mut bob);
    let (_, pending) = evolution(
        alice
            .send(SendIntent::SelfUpdate {
                group_id: group_id.clone(),
            })
            .unwrap(),
    );
    for body in ["memory", "named", "owed"] {
        let queued = alice
            .send(SendIntent::AppMessage {
                group_id: group_id.clone(),
                payload: app_payload_for(&alice, body),
                expected_epoch: None,
                only_to_members: None,
            })
            .unwrap();
        assert!(matches!(queued, SendResult::Queued { .. }), "{queued:?}");
    }
    alice.confirm_published(pending).unwrap();
    let drained: Vec<_> = alice
        .advance_convergence(&group_id)
        .unwrap()
        .into_iter()
        .map(|result| {
            let SendResult::ApplicationMessage { msg, .. } = result else {
                panic!("queued messages drain as application messages, got {result:?}")
            };
            let (_, intent_id) = alice
                .regenerated_queued_intent_for_message(&msg.id)
                .unwrap();
            (msg, intent_id)
        })
        .collect();
    let [(memory_msg, memory), (named_msg, named), (_, owed)] = drained.as_slice() else {
        panic!("all three drain, got {}", drained.len())
    };

    // Memory alone holds all three: no fanout is stored yet.
    assert!(alice.advance_convergence(&group_id).unwrap().is_empty());

    // The host stores the second message's fanout, naming its intent, and a
    // retry clears memory for the second and the third. The stored name
    // still holds the second; the third is owed and drains again.
    let account_id = alice.self_id();
    let stage = |msg: &TransportMessage, pending, intent_id: &MessageId| {
        let TransportEnvelope::GroupMessage { transport_group_id } = &msg.envelope else {
            panic!("a group message: {:?}", msg.envelope)
        };
        let mut fanout = OutboundFanout::stage(
            cgka_traits::TransportPublishRequest {
                account_id: account_id.clone(),
                message: msg.clone(),
                target: cgka_traits::TransportPublishTarget::Group {
                    group_id: group_id.clone(),
                    transport_group_id: transport_group_id.clone(),
                    endpoints: vec![cgka_traits::TransportEndpoint(
                        "wss://in-flight.example".into(),
                    )],
                },
                required_acks: 1,
            },
            pending,
            Some(group_id.clone()),
            0,
        )
        .unwrap();
        fanout.set_queued_intent(intent_id.clone()).unwrap();
        fanout
    };
    alice
        .put_outbound_fanout(&stage(named_msg, None, named))
        .unwrap();
    alice.retry_regenerated_queued_intent(&group_id, named);
    alice.retry_regenerated_queued_intent(&group_id, owed);
    let again = alice.advance_convergence(&group_id).unwrap();
    let [SendResult::ApplicationMessage { msg, .. }] = again.as_slice() else {
        panic!("only the owed message drains again, got {again:?}")
    };
    assert_eq!(
        alice
            .regenerated_queued_intent_for_message(&msg.id)
            .map(|(_, intent_id)| intent_id),
        Some(owed.clone())
    );

    // A rolled-back commit's fanout names the first intent: no message
    // fanout, so it does not hold it.
    let mut rolled_back = stage(
        memory_msg,
        Some(cgka_traits::PendingStateRef::new(u64::MAX)),
        memory,
    );
    rolled_back.mark_mls_rolled_back().unwrap();
    alice.put_outbound_fanout(&rolled_back).unwrap();
    drop(alice);

    // After a restart only the stored message fanout holds its intent.
    let mut restarted = build_engine_with_storage(b"alice", storage.clone());
    restarted.hydrate_all_stored_groups().unwrap();
    let redrained: std::collections::HashSet<_> = restarted
        .advance_convergence(&group_id)
        .unwrap()
        .into_iter()
        .map(|result| {
            let SendResult::ApplicationMessage { msg, .. } = result else {
                panic!("queued messages drain as application messages, got {result:?}")
            };
            restarted
                .regenerated_queued_intent_for_message(&msg.id)
                .unwrap()
                .1
        })
        .collect();
    assert_eq!(
        redrained,
        std::collections::HashSet::from([memory.clone(), owed.clone()])
    );
    assert_eq!(
        storage
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .len(),
        3
    );
}

/// A held publication and an unresolved convergence input are mutually
/// exclusive, and that is what keeps a convergence pass from ever landing on
/// top of a staged commit.
///
/// This is the outbound half: the send preflight settles convergence *before*
/// it stages anything, so an unresolved input diverts the intent to the
/// retention queue and the group never leaves `Stable`. `begin_pending` is
/// never reached, so there is no window in which a pass could select a branch
/// under a publication this client is still holding.
#[test]
fn a_publication_is_never_staged_while_a_convergence_input_is_unresolved() {
    let clock = ManualConvergenceClock::new(1_000, 10_000);
    let mut alice = EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
        .legacy_compatibility_profile()
        .identity(pad32(b"alice"))
        .account_identity_proof_signer(proof_signer(b"alice"))
        .feature_registry(registry_with_reactions())
        .peeler(Box::new(MockPeeler))
        .convergence_clock(Arc::new(clock))
        .build()
        .unwrap();
    let mut bob = build(b"bob");
    let group_id = group_with_bob(&mut alice, &mut bob);
    let stable_epoch = alice.epoch(&group_id).unwrap();

    // Bob commits and Alice buffers it while she is still `Stable`, so it
    // becomes a live convergence input rather than retained transport bytes.
    let SendResult::GroupEvolution {
        msg,
        pending: bob_pending,
        ..
    } = bob
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .unwrap()
    else {
        panic!("expected a staged self-update")
    };
    bob.confirm_published(bob_pending).unwrap();
    assert!(matches!(
        alice.ingest(msg).unwrap(),
        IngestOutcome::Buffered { .. }
    ));

    let sent = alice
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .unwrap();
    assert!(
        matches!(sent, SendResult::Queued { .. }),
        "an unresolved convergence input must divert a group-state intent to the \
         retention queue instead of staging a commit, got {sent:?}"
    );
    assert!(
        alice
            .epoch_state(&group_id)
            .expect("alice tracks the group")
            .is_stable(),
        "the group must stay Stable: a staged commit here is the window in which \
         a convergence pass could overwrite a held publication"
    );
    assert_eq!(alice.epoch(&group_id).unwrap(), stable_epoch);
}

/// The inbound half of the same exclusion: once a publication is held,
/// `can_ingest` is false, so an arriving commit is retained as transport bytes
/// for deterministic replay rather than buffered as a convergence input. A
/// pass run against that group therefore has no branch to select — it is an
/// empty no-op, and the publication still resolves through its own transition.
#[test]
fn an_inbound_commit_under_a_held_publication_is_retained_not_converged() {
    let mut alice = build_engine_with_storage(
        b"alice",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
    );
    let mut bob = build(b"bob");
    let group_id = group_with_bob(&mut alice, &mut bob);

    let SendResult::GroupEvolution { pending, .. } = alice
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .unwrap()
    else {
        panic!("expected a staged self-update")
    };
    let staged_epoch = alice.epoch(&group_id).unwrap();
    assert!(
        alice
            .epoch_state(&group_id)
            .expect("alice tracks the group")
            .is_resolving_local_publish()
    );

    let SendResult::GroupEvolution {
        msg,
        pending: bob_pending,
        ..
    } = bob
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .unwrap()
    else {
        panic!("expected a staged self-update")
    };
    bob.confirm_published(bob_pending).unwrap();
    assert!(matches!(
        alice.ingest(msg).unwrap(),
        IngestOutcome::Buffered { .. }
    ));

    // The ungated public entry point, run at the worst possible moment.
    let result = alice
        .converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .expect("a pass over a held publication runs against no eligible input");
    assert!(
        result.selected_tip.is_none(),
        "a pass must have no branch to select while a publication is held"
    );
    assert!(result.accepted_commits.is_empty());
    assert_eq!(
        alice.epoch(&group_id).unwrap(),
        staged_epoch,
        "the pass must leave the held publication's epoch untouched"
    );

    let confirmed = alice
        .confirm_published(pending)
        .expect("the publication still resolves through its own transition");
    assert!(matches!(
        confirmed,
        cgka_traits::engine::GroupEvent::EpochChanged { to, .. } if to == staged_epoch
    ));
}
