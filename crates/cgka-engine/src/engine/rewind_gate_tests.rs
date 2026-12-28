//! The gates that refuse a group whose interrupted rewind could not be
//! restored at open (mdk#3272).
//!
//! `tests/engine/hydration_quarantine/rewind_restore_fault.rs` covers the ones
//! an app reaches, and the open that restores the group after all.

use super::test_support::{
    PassthroughPeeler, SeedProofSigner, carried as shared_carried, signing_key,
};
use crate::canonicalization::CanonicalizationPolicy;
use crate::openmls_projection::OpenMlsProjectionError;
use crate::{Engine, EngineBuilder};
use cgka_traits::engine::{
    CgkaEngine, CreateGroupRequest, GroupEvent, GroupHydrationQuarantineReason, SendIntent,
    SendResult,
};
use cgka_traits::error::EngineError;
use cgka_traits::storage::{MessageStorage, OutboundIntentStorage, StorageProvider};
use cgka_traits::transport::{TransportEnvelope, TransportMessage};
use cgka_traits::types::GroupId;
use std::sync::Arc;
use storage_sqlite::SqliteAccountStorage;

fn carried(payload: &[u8], envelope: TransportEnvelope) -> TransportMessage {
    shared_carried("rewind-gate-test", payload, envelope)
}

pub(super) fn client(seed: &[u8]) -> (Engine<SqliteAccountStorage>, SqliteAccountStorage) {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    (open(seed, &storage), storage)
}

fn open(seed: &[u8], storage: &SqliteAccountStorage) -> Engine<SqliteAccountStorage> {
    let key = signing_key(seed);
    EngineBuilder::new(storage.clone())
        .legacy_compatibility_profile()
        .identity(key.verifying_key().to_bytes().to_vec())
        .account_identity_proof_signer(Arc::new(SeedProofSigner(key)))
        .peeler(Box::new(PassthroughPeeler))
        .build()
        .unwrap()
}

/// Two crashes of an older version. Nothing tells which snapshot holds the
/// newer live state, so no open can restore the group.
fn leave_two_interrupted_rewinds(storage: &SqliteAccountStorage, group: &GroupId) {
    for name in ["openmls-retained-probe-left", "openmls-branch-probe-left"] {
        storage.create_group_state_snapshot(group, name).unwrap();
    }
}

fn create_group(
    alice: &mut Engine<SqliteAccountStorage>,
    name: &str,
    members: Vec<cgka_traits::engine::KeyPackage>,
) -> GroupId {
    let (group, created) = alice
        .create_group(CreateGroupRequest {
            name: name.into(),
            description: String::new(),
            members,
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![alice.self_id()],
        })
        .unwrap();
    let SendResult::GroupCreated { pending, .. } = created else {
        panic!("expected GroupCreated");
    };
    alice.confirm_published(pending).unwrap();
    group
}

#[test]
fn unknown_routes_do_not_cache() {
    let (mut engine, _) = client(b"unknown-route-cache");
    for route in 0..32u8 {
        let message = carried(
            &[route],
            TransportEnvelope::GroupMessage {
                transport_group_id: vec![route; 32],
            },
        );
        assert!(matches!(
            engine.ingest(message).unwrap(),
            cgka_traits::IngestOutcome::Ignored {
                category: cgka_traits::InputRejectionCategory::UnknownGroup,
            }
        ));
        assert!(
            engine.deferred_peel.is_empty(),
            "unknown routing ids must not allocate per-group recovery state"
        );
    }
}

#[test]
fn a_group_that_no_open_could_restore_is_refused_for_the_session() {
    const ALICE: &[u8] = b"alice-rewind-gate";
    let (mut alice, storage) = client(ALICE);
    let (mut bob, _) = client(b"bob-rewind-gate");
    let bob_kp = bob.fresh_key_package().unwrap();
    let group = create_group(&mut alice, "rewind gates", vec![]);
    // A staged invite: its commit is pending and its intent is recorded.
    let staged = alice
        .send(SendIntent::Invite {
            group_id: group.clone(),
            key_packages: vec![bob_kp],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::GroupEvolution { msg, .. } = staged else {
        panic!("expected a staged evolution, got {staged:?}");
    };
    let intents = storage.list_own_commit_intents(Some(&group)).unwrap();
    assert!(!intents.is_empty(), "the staged invite records its intent");
    drop(alice);
    leave_two_interrupted_rewinds(&storage, &group);
    let image = storage.group_replay_state_fingerprint(&group).unwrap();

    let mut alice = open(ALICE, &storage);
    alice.hydrate_all_stored_groups().unwrap();
    let quarantined = vec![(
        group.clone(),
        GroupHydrationQuarantineReason::RewindRestoreFailed,
    )];
    assert_eq!(alice.quarantined_groups(), quarantined);
    let events = alice.drain_events();
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(
                event,
                GroupEvent::GroupHydrationQuarantined { group_id, reason }
                    if *group_id == group
                        && *reason == GroupHydrationQuarantineReason::RewindRestoreFailed
            ))
            .count(),
        1,
        "{events:?}"
    );

    // The side gates refuse it, and nothing clears it this session.
    for intent in &intents {
        let reissued = alice.reissue_superseded_own_commit(&intent.commit_id);
        assert!(
            matches!(&reissued, Err(EngineError::UnknownGroup(id)) if *id == group),
            "reissue_superseded_own_commit must refuse the group, got {reissued:?}"
        );
    }
    assert!(
        alice
            .reissue_superseded_own_commits_from_state()
            .unwrap()
            .is_empty()
    );
    let missing = |result: Result<(), OpenMlsProjectionError>, gate: &str| {
        assert!(
            matches!(result, Err(OpenMlsProjectionError::MissingGroup)),
            "{gate} must refuse the group, got {result:?}"
        );
    };
    missing(
        alice.set_group_convergence_policy(&group, CanonicalizationPolicy::default()),
        "set_group_convergence_policy",
    );
    missing(
        alice.buffer_openmls_convergence_message(&group, msg),
        "buffer_openmls_convergence_message",
    );
    // A host's scheduler gets an answer: nothing this device can resolve.
    assert!(!alice.has_pending_convergence_inputs(&group).unwrap());
    assert!(!alice.retry_hydrate_quarantined_group(&group).unwrap());
    assert!(!alice.leave_hydration_quarantine(&group));
    assert_eq!(alice.quarantined_groups(), quarantined);

    assert_eq!(
        storage.group_replay_state_fingerprint(&group).unwrap(),
        image
    );
    assert_eq!(
        storage.list_own_commit_intents(Some(&group)).unwrap(),
        intents
    );
}

// A failed restore leaves a retained anchor's OpenMLS state in the store until
// the next open, so no engine path may load it (mdk#3280). Every other
// quarantine keeps genuine local state, which its repair reads.
#[test]
fn openmls_loads_refuse_only_a_failed_rewind_restore() {
    const ALICE: &[u8] = b"alice-mls-load-gate";
    let (mut alice, storage) = client(ALICE);
    let group = create_group(&mut alice, "mls load gate", vec![]);
    let loads = |alice: &Engine<SqliteAccountStorage>| {
        [
            alice.with_mls_group(&group, |mls_group| Ok(mls_group.epoch().as_u64())),
            alice
                .load_mls_group(&group)
                .map(|mls_group| mls_group.epoch().as_u64()),
        ]
    };
    // Another reason keeps loading: a hydration retry or a re-join reads it.
    alice.enter_hydration_quarantine(
        &group,
        GroupHydrationQuarantineReason::MemberValidationFailed,
    );
    assert!(matches!(loads(&alice), [Ok(_), Ok(_)]));

    drop(alice);
    leave_two_interrupted_rewinds(&storage, &group);
    for load in loads(&open(ALICE, &storage)) {
        assert!(
            matches!(&load, Err(EngineError::UnknownGroup(id)) if *id == group),
            "every load must refuse the group, got {load:?}"
        );
    }
}
