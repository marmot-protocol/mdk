//! An admin's Leave owned by the engine (mdk#3014): `StepDownAndLeave`
//! records the leave request before anything is published, and the leave
//! re-drive stages the step-down and then the SelfRemove from that request.

use super::*;

/// alice creates the group with bob as a second admin.
fn two_admins(
    alice_id: &[u8],
    bob_id: &[u8],
) -> (
    Engine<SqliteAccountStorage>,
    SqliteAccountStorage,
    Engine<SqliteAccountStorage>,
    GroupId,
) {
    let (mut alice, alice_storage) = build_with_storage(alice_id);
    let mut bob = build_client(bob_id);
    let bob_kp = bob.fresh_key_package().unwrap();
    let (gid, created) = alice
        .create_group(CreateGroupRequest {
            name: "admin leave".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![bob.self_id()],
        })
        .unwrap();
    let SendResult::GroupCreated { pending, welcomes } = created else {
        panic!("legacy create")
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    alice.confirm_published(pending).unwrap();
    join_raw(&mut bob, welcomes.remove(0)).unwrap();
    (alice, alice_storage, bob, gid)
}

fn is_admin(engine: &Engine<SqliteAccountStorage>, gid: &GroupId) -> bool {
    let own = engine.self_id();
    engine
        .admin_pubkeys(gid)
        .unwrap()
        .iter()
        .any(|admin| admin.as_slice() == own.as_slice())
}

fn step_down_and_leave(
    engine: &mut Engine<SqliteAccountStorage>,
    gid: &GroupId,
) -> cgka_traits::storage::LeaveRequest {
    let SendResult::LeaveRequested { request } = engine
        .send(SendIntent::StepDownAndLeave {
            group_id: gid.clone(),
        })
        .unwrap()
    else {
        panic!("an admin's leave is a recorded request")
    };
    request
}

/// The call records the leave and publishes nothing; asking again returns
/// the same request. The next drain stages the step-down, and once that
/// Commit is applied the next one proposes the SelfRemove that bob, still an
/// admin, can commit.
#[test]
fn an_admins_leave_is_recorded_before_anything_is_published() {
    let (mut alice, alice_storage, mut bob, gid) =
        two_admins(b"admin-leave-alice", b"admin-leave-bob");
    let epoch = alice.epoch(&gid).unwrap();

    let request = step_down_and_leave(&mut alice, &gid);
    assert_eq!(request.last_proposed_epoch, None);
    assert_eq!(
        alice_storage.leave_request(&gid).unwrap(),
        Some(request.clone()),
        "durable before anything is published"
    );
    assert!(alice.drain_auto_publish().is_empty());
    assert!(alice.drain_auto_proposals().is_empty());
    assert_eq!(alice.epoch(&gid).unwrap(), epoch);
    assert!(is_admin(&alice, &gid));
    assert!(alice.leave_in_progress(&gid).unwrap());
    assert!(
        alice.drain_pending_convergence_groups().contains(&gid),
        "the request wakes its group"
    );
    assert_eq!(step_down_and_leave(&mut alice, &gid), request);

    alice.advance_convergence(&gid).unwrap();
    let mut staged = alice.drain_auto_publish();
    assert_eq!(staged.len(), 1, "the step-down");
    assert!(alice.drain_auto_proposals().is_empty(), "no SelfRemove yet");
    let step_down = staged.remove(0);
    alice.confirm_published(step_down.pending).unwrap();
    assert!(!is_admin(&alice, &gid));

    alice.advance_convergence(&gid).unwrap();
    let proposals = alice.drain_auto_proposals();
    assert_eq!(proposals.len(), 1, "the SelfRemove");
    assert_eq!(
        alice_storage
            .leave_request(&gid)
            .unwrap()
            .and_then(|request| request.last_proposed_epoch),
        Some(alice.epoch(&gid).unwrap())
    );

    bob.ingest(step_down.msg).unwrap();
    converge_buffered_commit(&mut bob, &gid);
    assert_eq!(bob.epoch(&gid).unwrap(), alice.epoch(&gid).unwrap());
    let alice_id = alice.self_id();
    assert!(
        !bob.admin_pubkeys(&gid)
            .unwrap()
            .iter()
            .any(|admin| admin.as_slice() == alice_id.as_slice())
    );
    assert_eq!(
        bob.ingest(proposals[0].clone()).unwrap(),
        IngestOutcome::Processed
    );
    bob.scheduled_self_remove_auto_commit_delay_ms(&gid)
        .unwrap()
        .expect("Bob can commit the demoted admin's SelfRemove");
}

/// A step-down no relay takes is rolled back, and the leave request still owes
/// it: it is staged again after a wait that doubles with each refusal, rather
/// than on every drain. One that is accepted moves the group on, and the
/// SelfRemove follows at once.
#[test]
fn an_admins_refused_step_down_is_staged_again_after_a_growing_wait() {
    let (alice, alice_storage, _bob, gid) =
        two_admins(b"refused-step-down-alice", b"refused-step-down-bob");
    drop(alice);
    let clock = cgka_engine::ManualConvergenceClock::new(1_000, 10_000);
    let open = || {
        let storage = alice_storage.clone();
        let mut alice = build_clock_client(b"refused-step-down-alice", storage, &clock);
        alice.hydrate_all_stored_groups().unwrap();
        alice
    };
    let mut alice = open();
    step_down_and_leave(&mut alice, &gid);

    for wait_ms in [30_000, 60_000] {
        alice.advance_convergence(&gid).unwrap();
        let step_down = alice.drain_auto_publish().remove(0);
        alice.drain_pending_convergence_groups();
        alice.publish_failed(step_down.pending).unwrap();
        assert!(is_admin(&alice, &gid));
        assert!(alice.drain_pending_convergence_groups().contains(&gid));
        drop(alice);
        alice = open();
        assert_eq!(
            alice.leave_redrive_delay_ms(&gid).unwrap(),
            Some(wait_ms),
            "the wait outlives a restart"
        );

        clock.advance_ms(wait_ms - 1);
        alice.advance_convergence(&gid).unwrap();
        assert!(alice.drain_auto_publish().is_empty(), "staged too early");
        clock.advance_ms(1);
        assert_eq!(alice.leave_redrive_delay_ms(&gid).unwrap(), Some(0));
    }

    alice.advance_convergence(&gid).unwrap();
    let step_down = alice.drain_auto_publish().remove(0);
    alice.confirm_published(step_down.pending).unwrap();
    assert_eq!(alice.leave_redrive_delay_ms(&gid).unwrap(), Some(0));
    alice.advance_convergence(&gid).unwrap();
    assert_eq!(alice.drain_auto_proposals().len(), 1, "the SelfRemove");
    assert_eq!(alice.leave_redrive_delay_ms(&gid).unwrap(), None);
}

/// Only the step-down a leave staged itself makes it wait. A commit the admin
/// had in flight when asking to leave says nothing about the leave.
#[test]
fn another_refused_commit_does_not_delay_an_admins_leave() {
    let (mut alice, _storage, _bob, gid) =
        two_admins(b"refused-rename-alice", b"refused-rename-bob");
    let SendResult::GroupEvolution { pending, .. } = alice
        .send(SendIntent::SelfUpdate {
            group_id: gid.clone(),
        })
        .unwrap()
    else {
        panic!("a self-update commit")
    };
    step_down_and_leave(&mut alice, &gid);
    alice.publish_failed(pending).unwrap();
    assert_eq!(alice.leave_redrive_delay_ms(&gid).unwrap(), Some(0));
}

/// The last active admin cannot step down, so its leave is refused before
/// anything is recorded. A member's call is an ordinary Leave.
#[test]
fn step_down_and_leave_refuses_the_last_admin_and_is_a_leave_for_a_member() {
    let (mut alice, alice_storage) = build_with_storage(b"last-admin-leave-alice");
    let (mut bob, bob_storage) = build_with_storage(b"last-admin-leave-bob");
    let bob_kp = bob.fresh_key_package().unwrap();
    let (gid, created) = alice
        .create_group(CreateGroupRequest {
            name: "last admin".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::GroupCreated { pending, welcomes } = created else {
        panic!("legacy create")
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    alice.confirm_published(pending).unwrap();
    join_raw(&mut bob, welcomes.remove(0)).unwrap();

    let refused = alice.send(SendIntent::StepDownAndLeave {
        group_id: gid.clone(),
    });
    assert!(
        matches!(refused, Err(EngineError::AdminDepletion { .. })),
        "{refused:?}"
    );
    assert_eq!(alice_storage.leave_request(&gid).unwrap(), None);
    assert!(!alice.leave_in_progress(&gid).unwrap());
    assert!(alice.drain_auto_publish().is_empty());

    let epoch = bob.epoch(&gid).unwrap();
    let left = bob
        .send(SendIntent::StepDownAndLeave {
            group_id: gid.clone(),
        })
        .unwrap();
    assert!(matches!(left, SendResult::Proposal { .. }), "a SelfRemove");
    assert_eq!(
        bob_storage
            .leave_request(&gid)
            .unwrap()
            .and_then(|request| request.last_proposed_epoch),
        Some(epoch)
    );
}

/// bob steps down on a longer branch from the epoch alice's step-down
/// left. A pass outside the async convergence wrapper selects his branch,
/// which undoes alice's step-down and leaves her the last admin. Applying
/// it schedules the group, so the next advance re-drives her leave and
/// records it as blocked; nothing else would wake the group without
/// unrelated traffic.
#[test]
fn a_branch_that_blocks_a_leave_schedules_its_redrive() {
    let (mut alice, alice_storage, mut bob, gid) =
        two_admins(b"rival-redrive-alice", b"rival-redrive-bob");
    step_down_and_leave(&mut alice, &gid);
    alice.advance_convergence(&gid).unwrap();
    let step_down = alice.drain_auto_publish().remove(0);
    alice.confirm_published(step_down.pending).unwrap();
    alice.advance_convergence(&gid).unwrap();
    assert_eq!(alice.drain_auto_proposals().len(), 1, "the SelfRemove");
    assert!(!is_admin(&alice, &gid));

    let alice_admin = alice.self_id().as_slice().to_vec();
    let mut rival = Vec::new();
    for intent in [
        SendIntent::SelfUpdate {
            group_id: gid.clone(),
        },
        SendIntent::UpdateAppComponents {
            group_id: gid.clone(),
            updates: vec![cgka_traits::app_components::AppComponentData {
                component_id: GROUP_ADMIN_POLICY_COMPONENT_ID,
                data: encode_admin_policy_for_test(std::slice::from_ref(&alice_admin)),
            }],
        },
    ] {
        let SendResult::GroupEvolution { msg, pending, .. } = bob.send(intent).unwrap() else {
            panic!("bob's commit")
        };
        bob.confirm_published(pending).unwrap();
        rival.push(msg);
    }
    for msg in rival {
        alice.ingest(msg).unwrap();
    }
    // Only the pass below may schedule the group.
    alice.drain_pending_convergence_groups();
    converge_buffered_commit(&mut alice, &gid);
    assert_eq!(alice.epoch(&gid).unwrap(), bob.epoch(&gid).unwrap());
    assert!(is_admin(&alice, &gid), "bob's branch undid the step-down");
    assert_eq!(alice.leave_redrive_delay_ms(&gid).unwrap(), Some(0));
    assert!(
        alice.drain_pending_convergence_groups().contains(&gid),
        "the selected branch wakes the leave"
    );

    alice.advance_convergence(&gid).unwrap();
    assert!(alice.drain_auto_publish().is_empty(), "no step-down");
    assert_eq!(
        alice_storage
            .leave_request(&gid)
            .unwrap()
            .and_then(|request| request.blocked),
        Some(LeaveBlockReason::LastActiveAdmin)
    );
}
