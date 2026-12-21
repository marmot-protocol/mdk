//! Crash-during-publish recovery at session open (mdk#150).
//!
//! The publish-before-apply contract durably persists a staged commit
//! (`MlsGroupState::PendingCommit`) at send time and resolves it only when the
//! application calls `confirm_published` / `publish_failed`. A crash between
//! transport publish and that resolution leaves the staged commit on disk while
//! the in-memory `PendingStateRef` is gone — so without recovery the group is
//! stranded: every later commit-creating operation fails on the leftover
//! pending commit forever.
//!
//! `hydrate_all_stored_groups` (the eager path behind `AccountDeviceSession::open`)
//! must detect that surviving pending commit, clear it (treating it as
//! publish-failed), re-derive the Marmot record, and surface a typed
//! `GroupEvent::PendingCommitRecovered` so the app can resync.

#![expect(
    clippy::disallowed_methods,
    reason = "tests read stored records and OpenMLS state directly to assert what the engine persisted"
)]

use crate::support::{MockPeeler, selfremove_registry};
use cgka_engine::feature_registry::FeatureRegistry;
use cgka_engine::{ConvergenceClock, Engine, EngineBuilder};
use cgka_traits::engine::{
    CgkaEngine, GroupEvent, KeyPackage, OutboundWelcome, SendIntent, SendResult,
};
use cgka_traits::engine_state::PendingStateRef;

use crate::support;
use cgka_traits::message::{MessageState, StoredMessagePayload};
use cgka_traits::storage::{CommittedRosterStorage, GroupStorage, MessageStorage};
use cgka_traits::transport::{TransportEnvelope, TransportMessage};
use cgka_traits::types::{EpochId, GroupId, MessageId};
use storage_sqlite::{SqlCipherKey, SqliteAccountStorage};
use support::committed_roster::checked_committed_roster;
use support::group_request;
use support::raw_inbox::{join_raw, seal_and_bind};

const PEELER: MockPeeler = MockPeeler::with_source("pending-commit-recovery");

#[path = "pending_commit_recovery/recovery_mirror.rs"]
mod recovery_mirror;

fn client_builder(
    storage: SqliteAccountStorage,
    identity: &[u8],
) -> EngineBuilder<SqliteAccountStorage> {
    support::signed_builder(storage, identity)
        .legacy_compatibility_profile()
        .peeler(Box::new(PEELER))
}

fn build_client(storage: SqliteAccountStorage, identity: &[u8]) -> Engine<SqliteAccountStorage> {
    client_builder(storage, identity)
        .feature_registry(FeatureRegistry::new())
        .build()
        .expect("build engine")
}

fn stage_group(
    alice: &mut Engine<SqliteAccountStorage>,
    name: &str,
    members: Vec<KeyPackage>,
) -> (GroupId, PendingStateRef, Vec<OutboundWelcome>) {
    let (group_id, create) = alice.create_group(group_request(name, members)).unwrap();
    match create {
        SendResult::GroupCreated { pending, welcomes } => (group_id, pending, welcomes),
        other => panic!("expected GroupCreated, got {other:?}"),
    }
}

fn stage_invite(
    alice: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
    key_package: KeyPackage,
) -> (PendingStateRef, Vec<OutboundWelcome>) {
    match alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![key_package],
            initial_admins: vec![],
        })
        .unwrap()
    {
        SendResult::GroupEvolution {
            pending, welcomes, ..
        } => (pending, welcomes),
        other => panic!("expected GroupEvolution, got {other:?}"),
    }
}

/// Crash after staging an invite (publish-before-apply leaves a persisted
/// `PendingCommit`), then reopen: hydrate must clear the staged commit, roll
/// the Marmot record back to the pre-stage epoch + member set, emit
/// `PendingCommitRecovered`, and leave the group usable for a fresh commit.
#[test]
fn reopen_after_crash_during_publish_recovers_stranded_pending_commit() {
    let dir = tempfile::tempdir().unwrap();
    let alice_path = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::raw([0x42; 32]);

    let group_id;
    let stranded_welcome_id;
    let created;

    // ── Phase 1: create + confirm a group, then stage an invite and "crash"
    //    before resolving the publish. ───────────────────────────────────────
    {
        let alice_store = SqliteAccountStorage::open_encrypted(&alice_path, &key).unwrap();
        let bob_store = SqliteAccountStorage::in_memory_for_test().unwrap();
        let carol_store = SqliteAccountStorage::in_memory_for_test().unwrap();
        let mut alice = build_client(alice_store.clone(), b"alice-pcr");
        let mut bob = build_client(bob_store, b"bob-pcr");
        let mut carol = build_client(carol_store, b"carol-pcr");

        let bob_kp = bob.fresh_key_package().unwrap();
        let (gid, pending, _) = stage_group(&mut alice, "pcr", vec![bob_kp]);
        group_id = gid;
        alice.confirm_published(pending).unwrap();
        assert_eq!(alice.epoch(&group_id).unwrap(), EpochId(1));
        assert_eq!(alice.members(&group_id).unwrap().len(), 2);
        created = checked_committed_roster(&alice, &alice_store, &group_id);

        // Stage an invite of carol. This persists the staged commit to MLS
        // storage but does NOT merge it; the projection puts carol in the
        // member list immediately.
        let carol_kp = carol.fresh_key_package().unwrap();
        let (_, welcomes) = stage_invite(&mut alice, &group_id, carol_kp);
        stranded_welcome_id = seal_and_bind(&mut alice, &welcomes)
            .into_iter()
            .next()
            .expect("invite produces a Welcome")
            .id;
        assert_eq!(
            alice.members(&group_id).unwrap().len(),
            3,
            "carol projected pre-confirm"
        );
        assert_eq!(
            checked_committed_roster(&alice, &alice_store, &group_id),
            created
        );

        // "Crash": drop the engine without calling confirm_published /
        // publish_failed. The pending commit is now stranded on disk.
        drop(alice);
    }

    // ── Phase 2: reopen the same encrypted storage and hydrate. ──────────────
    let reopened_store = SqliteAccountStorage::open_encrypted(&alice_path, &key).unwrap();
    // Sanity: the Marmot record still carries the projected (pre-merge) member
    // set written at send time.
    assert_eq!(
        reopened_store.get_group(&group_id).unwrap().members.len(),
        3,
        "stranded projection persisted across the crash"
    );
    assert_eq!(
        reopened_store.committed_roster(&group_id).unwrap().as_ref(),
        Some(&created),
        "the stranded projection never reached the committed roster"
    );

    let reopened_store_probe = reopened_store.clone();
    let mut alice = build_client(reopened_store, b"alice-pcr");
    alice
        .hydrate_all_stored_groups()
        .expect("hydrate must recover, not error");

    // The recovery event was surfaced so the app can resync.
    let events = alice.drain_events();
    let recovered = events.iter().find_map(|e| match e {
        GroupEvent::PendingCommitRecovered {
            group_id: g,
            recovered_epoch,
        } if g == &group_id => Some(*recovered_epoch),
        _ => None,
    });
    assert_eq!(
        recovered,
        Some(EpochId(1)),
        "expected PendingCommitRecovered at the pre-stage epoch, got events: {events:?}"
    );

    assert_eq!(
        alice
            .prepare_convergence_cutoff_delay_ms(&group_id)
            .unwrap(),
        None,
        "the abandoned invite must not open a convergence pass"
    );
    // The group is back at the pre-stage epoch with the staged invite dropped.
    assert_eq!(alice.epoch(&group_id).unwrap(), EpochId(1));
    assert_eq!(
        alice.members(&group_id).unwrap().len(),
        2,
        "carol dropped after recovery"
    );
    assert_eq!(
        checked_committed_roster(&alice, &reopened_store_probe, &group_id),
        created,
        "clearing the stranded commit leaves the committed roster and its revision"
    );
    let retired_welcome = reopened_store_probe
        .get_message(&stranded_welcome_id)
        .expect("rolled-back Welcome remains a terminal tracked artifact");
    assert_eq!(retired_welcome.state, MessageState::Failed);
    assert!(
        StoredMessagePayload::decode(&retired_welcome.payload)
            .unwrap()
            .as_outbound_welcome()
            .is_some(),
        "cold rollback must make the app index able to retire the orphan"
    );
    assert!(
        alice
            .outstanding_sent_welcomes()
            .unwrap()
            .iter()
            .all(|(_, welcome)| welcome.id != stranded_welcome_id),
        "cold rollback must leave no deliverable Welcome for the stranded invite"
    );
    assert!(
        alice
            .tracked_outbound_welcome_ids()
            .unwrap()
            .contains(&stranded_welcome_id),
        "the app repair index must be able to recognize and retire the canceled row"
    );
    assert!(
        alice.stored_sent_welcome(&stranded_welcome_id).is_err(),
        "an explicit redelivery handle must reject the rolled-back Welcome"
    );

    // The group is no longer wedged: a fresh commit-creating operation must
    // succeed rather than failing on the leftover pending commit.
    let mut carol = build_client(
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        b"carol-pcr-2",
    );
    let carol_kp = carol.fresh_key_package().unwrap();
    let (retry_pending, _) = stage_invite(&mut alice, &group_id, carol_kp);
    alice.confirm_published(retry_pending).unwrap();
    assert_eq!(alice.epoch(&group_id).unwrap(), EpochId(2));
    assert_eq!(alice.members(&group_id).unwrap().len(), 3);
    let confirmed = checked_committed_roster(&alice, &reopened_store_probe, &group_id);
    assert_eq!(confirmed.members.ids().len(), 3);
    assert!(confirmed.revision > created.revision);
}

/// Regression for the auto-commit leave path (mdk#150 follow-up).
///
/// A deferred SelfRemove auto-commit legitimately persists a staged commit
/// across a process boundary: a remaining member stages the commit, projects
/// the departing member out of the Marmot record *forward*, and a later run
/// publishes + confirms it. The crash-recovery clear at
/// hydrate must NOT fire on this surviving commit — rolling it back re-derives
/// the record from the pre-stage MLS state and re-adds the member who already
/// left, forking convergence (the CLI `groups_leave_publishes_self_remove`
/// failure). Hydrate must leave a member-removing staged commit untouched.
#[test]
fn reopen_preserves_deferred_selfremove_auto_commit() {
    for with_fanout in [false, true] {
        reopen_selfremove(with_fanout);
    }
}

fn reopen_selfremove(with_fanout: bool) {
    use cgka_traits::ingest::IngestOutcome;
    use cgka_traits::{
        OutboundFanout, StorageProvider as _, TransportEndpoint, TransportPublishRequest,
        TransportPublishTarget,
    };

    let dir = tempfile::tempdir().unwrap();
    let alice_path = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::raw([0x42; 32]);

    let clock = cgka_engine::ManualConvergenceClock::new(0, 10_000);
    let build_selfremove_client = |storage, identity: &[u8]| {
        client_builder(storage, identity)
            .feature_registry(selfremove_registry())
            .convergence_clock(std::sync::Arc::new(clock.clone()))
            .build()
            .expect("build engine")
    };
    let group_id;
    let bob_member_id;
    let publication;

    // ── Phase 1: create + confirm a 3-member group, then ingest bob's
    //    SelfRemove so alice schedules then stages an auto-commit, and "crash"
    //    before resolving the publish. ─────────────────────────────────────
    {
        let alice_store = SqliteAccountStorage::open_encrypted(&alice_path, &key).unwrap();
        let bob_store = SqliteAccountStorage::in_memory_for_test().unwrap();
        let carol_store = SqliteAccountStorage::in_memory_for_test().unwrap();
        let mut alice = build_selfremove_client(alice_store, b"alice-dsr");
        let mut bob = build_selfremove_client(bob_store, b"bob-dsr");
        let mut carol = build_selfremove_client(carol_store, b"carol-dsr");
        bob_member_id = bob.self_id();

        let bob_kp = bob.fresh_key_package().unwrap();
        let carol_kp = carol.fresh_key_package().unwrap();
        let (gid, pending, welcomes) = stage_group(&mut alice, "dsr", vec![bob_kp, carol_kp]);
        group_id = gid;
        let mut welcomes = seal_and_bind(&mut alice, &welcomes);
        alice.confirm_published(pending).unwrap();
        let (welcome_for_bob, _welcome_for_carol) = (welcomes.remove(0), welcomes.remove(0));
        join_raw(&mut bob, welcome_for_bob).unwrap();
        assert_eq!(alice.epoch(&group_id).unwrap(), EpochId(1));
        assert_eq!(alice.members(&group_id).unwrap().len(), 3);

        // Bob (non-admin) leaves → SelfRemove proposal.
        let proposal = match bob
            .send(SendIntent::Leave {
                group_id: group_id.clone(),
            })
            .unwrap()
        {
            SendResult::Proposal { msg } => msg,
            other => panic!("expected Proposal, got {other:?}"),
        };

        // Alice ingests it — she is a remaining non-target member, so the
        // auto-committer schedules a delayed commit.
        let routed = TransportMessage {
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
            ..proposal
        };
        let outcome = alice.ingest(routed).unwrap();
        assert!(matches!(outcome, IngestOutcome::Processed));
        assert!(alice.drain_auto_publish().is_empty());
        clock.advance_ms(2_000);
        // Explicit clock time, through the same drain: the host entry point's
        // wall-clock slice can expire on a loaded runner before this work lands.
        let advanced = alice
            .converge_and_drain_queued_outbound_intents(&group_id, clock.now().monotonic_ms)
            .unwrap();
        assert!(advanced.is_empty());
        // Once the delayed auto-commit is staged, bob is projected out of the
        // record (epoch advances to the projected value, bob dropped).
        assert_eq!(
            alice.members(&group_id).unwrap().len(),
            2,
            "bob projected out at auto-commit stage time"
        );
        // The staged auto-commit exists but has NOT been resolved
        // (confirm/fail). "Crash" by dropping alice with it still pending.
        let mut staged = alice.drain_auto_publish();
        assert_eq!(staged.len(), 1);
        publication = staged.pop().unwrap();
        if with_fanout {
            let TransportEnvelope::GroupMessage { transport_group_id } = &publication.msg.envelope
            else {
                panic!("expected a group commit");
            };
            let fanout = OutboundFanout::stage(
                TransportPublishRequest {
                    account_id: alice.self_id(),
                    target: TransportPublishTarget::Group {
                        group_id: group_id.clone(),
                        transport_group_id: transport_group_id.clone(),
                        endpoints: vec![TransportEndpoint("wss://leave.example".into())],
                    },
                    message: publication.msg.clone(),
                    required_acks: 1,
                },
                Some(publication.pending),
                Some(group_id.clone()),
                0,
            )
            .unwrap();
            alice.put_outbound_fanout(&fanout).unwrap();
        }
        drop(alice);
    }

    // ── Phase 2: reopen and hydrate. The staged SelfRemove commit must
    //    survive untouched — bob stays removed, no PendingCommitRecovered. ───
    let reopened_store = SqliteAccountStorage::open_encrypted(&alice_path, &key).unwrap();
    assert_eq!(
        reopened_store.get_group(&group_id).unwrap().members.len(),
        2,
        "forward-projected leave persisted across the crash"
    );

    let load_native = || {
        openmls::group::MlsGroup::load(
            reopened_store.mls_storage(),
            &openmls::group::GroupId::from_slice(group_id.as_slice()),
        )
        .unwrap()
        .unwrap()
    };
    let assert_staged = || {
        let native = load_native();
        assert_eq!(native.epoch().as_u64(), 1);
        let mut proposals = native.pending_commit().unwrap().queued_proposals();
        assert!(matches!(
            proposals.next().unwrap().proposal(),
            openmls::prelude::Proposal::SelfRemove
        ));
        assert!(proposals.next().is_none());
    };
    assert_staged();
    let mut alice = build_selfremove_client(reopened_store.clone(), b"alice-dsr");
    alice
        .hydrate_all_stored_groups()
        .expect("hydrate must not error on a deferred selfremove");

    assert_staged();
    let events = alice.drain_events();
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, GroupEvent::PendingCommitRecovered { .. })),
        "hydrate must NOT treat a deferred selfremove as a crash strand; got {events:?}"
    );

    // The departing member stays gone — the leave is not rewound.
    let members = alice.members(&group_id).unwrap();
    assert_eq!(members.len(), 2, "bob must remain removed after reopen");
    assert!(
        !members.iter().any(|m| m.id == bob_member_id),
        "bob must not be re-added by recovery; got {members:?}"
    );
    if with_fanout {
        let mut fanouts = alice.outbound_fanouts().unwrap();
        assert_eq!(fanouts.len(), 1);
        let fanout = &mut fanouts[0];
        assert_eq!(fanout.request().message, publication.msg);
        assert_eq!(fanout.pending_ref(), Some(publication.pending));
        fanout.mark_attempt_started_at(0, 100).unwrap();
        alice.put_outbound_fanout(fanout).unwrap();
        fanout.mark_target_accepted(0).unwrap();
        alice
            .confirm_published_fanout(publication.pending, fanout)
            .unwrap();
        let merged = load_native();
        assert!(merged.pending_commit().is_none());
        assert_eq!(merged.epoch().as_u64(), 2);
        let roster = checked_committed_roster(&alice, &reopened_store, &group_id);
        assert_eq!(roster.members.ids().len(), 2);
        assert!(!roster.members.ids().contains(&bob_member_id));
    }
}
