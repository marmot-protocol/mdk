//! A commit that arrives before its parent, when both are on a side branch.
//!
//! The device already holds a state for the child's source epoch, its own
//! branch's. That state does not authenticate the child, which says nothing
//! about its validity: the child waits for its parent or for the horizon
//! (protocol-core/convergence.md, "Candidate branches").

use super::*;

/// ```text
/// 1 -> 2 (a)
/// `--> 2' (b) -> 3' (b2)
/// ```
struct Fork {
    carol: Engine<SqliteAccountStorage>,
    storage: SqliteAccountStorage,
    group_id: GroupId,
    alice: Engine<SqliteAccountStorage>,
    alice_storage: SqliteAccountStorage,
    a: TransportMessage,
    /// A sibling of `a` that removes Carol.
    eviction: TransportMessage,
    b: TransportMessage,
    b2: TransportMessage,
    /// A sibling of `b2` that its own parent refuses: it removes the admin
    /// Alice and leaves her in the admin list.
    invalid_b2: TransportMessage,
    now_ms: u64,
}

impl Fork {
    fn new() -> Self {
        let (mut alice, alice_storage) = client_and_storage(b"alice");
        let (mut bob, bob_storage) = client_and_storage(b"bob");
        let (mut carol, storage) = client_and_storage(b"carol");
        let group_id = joined_group(
            "orphan-side-branch",
            vec![bob.self_id()],
            &mut alice,
            &mut [&mut bob, &mut carol],
        );
        let raw_removal = |storage: &SqliteAccountStorage, sender: MemberId, target: MemberId| {
            let commit = raw_remove_members_commit(storage, &sender, &group_id, &[target]);
            route(commit, &group_id)
        };
        let eviction = raw_removal(&alice_storage, alice.self_id(), carol.self_id());
        let a = self_update(&mut alice, &group_id);
        let b = self_update(&mut bob, &group_id);
        let invalid_b2 = raw_removal(&bob_storage, bob.self_id(), alice.self_id());
        let b2 = self_update(&mut bob, &group_id);
        Self {
            carol,
            storage,
            group_id,
            alice,
            alice_storage,
            a,
            eviction,
            b,
            b2,
            invalid_b2,
            now_ms: 1_000_000,
        }
    }

    /// Resolve `messages` in one pass of their own.
    fn settle(
        &mut self,
        messages: &[TransportMessage],
    ) -> cgka_engine::canonicalization::CanonicalizationResult {
        self.now_ms += 1_000_000;
        for message in messages {
            buffer_at(
                &mut self.carol,
                &self.group_id,
                message.clone(),
                self.now_ms,
            );
        }
        // The first call after a restart only moves an open pass's deadlines
        // onto the new clock.
        converge_at(&mut self.carol, &self.group_id, self.now_ms + 400_000);
        let result = converge_at(&mut self.carol, &self.group_id, self.now_ms + 500_000);
        assert_eq!(result.convergence_status, ConvergenceStatus::Settled);
        result
    }

    fn restart(&mut self) {
        self.carol = build_client_with_storage(b"carol", self.storage.clone());
        self.carol.hydrate_stable_groups_from_storage().unwrap();
        self.carol.ensure_hydrated(&self.group_id).unwrap();
    }

    fn state_of(&self, message: &TransportMessage) -> MessageState {
        self.storage
            .get_message(&content_id(message))
            .unwrap()
            .state
    }
}

#[test]
fn every_arrival_order_of_a_side_branch_settles_on_the_same_branch() {
    for restart in [false, true] {
        for order in ["a b b2", "a b2 b", "b2 a b", "b2 b a", "b a b2", "b b2 a"] {
            let mut fork = Fork::new();
            for name in order.split(' ') {
                let message = match name {
                    "a" => fork.a.clone(),
                    "b" => fork.b.clone(),
                    _ => fork.b2.clone(),
                };
                fork.settle(&[message]);
                if restart {
                    fork.restart();
                }
            }
            assert_eq!(
                (
                    fork.carol.epoch(&fork.group_id).unwrap(),
                    fork.state_of(&fork.a),
                    fork.state_of(&fork.b),
                    fork.state_of(&fork.b2),
                ),
                (
                    EpochId(3),
                    MessageState::ConvergenceDeferred,
                    MessageState::Processed,
                    MessageState::Processed,
                ),
                "order {order}, restart {restart}"
            );
        }
    }
}

/// Waiting is for a missing parent only. The parent's own refusal is final.
#[test]
fn an_orphan_that_its_parent_refuses_is_rejected_when_the_parent_arrives() {
    let mut fork = Fork::new();
    let (a, b, invalid) = (fork.a.clone(), fork.b.clone(), fork.invalid_b2.clone());
    fork.settle(&[a]);
    fork.settle(std::slice::from_ref(&invalid));
    assert_eq!(fork.state_of(&invalid), MessageState::ConvergenceDeferred);

    fork.settle(&[b]);
    assert_eq!(fork.state_of(&invalid), MessageState::EpochInvalidated);
    assert_eq!(fork.carol.epoch(&fork.group_id).unwrap(), EpochId(2));
}

/// A branch that removed this device opens nothing any more, so its refusal says
/// nothing about a commit whose parent kept the device. A proposal that waits
/// for the same epoch is refused there first and must not count against it, nor
/// against the removal itself.
#[test]
fn a_branch_that_removed_this_device_does_not_reject_the_rival_branch() {
    let mut fork = Fork::new();
    let (eviction, b, b2) = (fork.eviction.clone(), fork.b.clone(), fork.b2.clone());
    let crypto = cgka_engine::provider::new_crypto();
    let provider = EngineOpenMlsProvider::<SqliteAccountStorage>::new(
        &crypto,
        fork.alice_storage.mls_storage(),
    );
    let (mut alice, signer) =
        load_group_and_signer(&fork.alice_storage, &fork.alice.self_id(), &fork.group_id);
    let (proposal, _) = alice
        .propose_self_update(
            &provider,
            &signer,
            openmls::prelude::LeafNodeParameters::default(),
        )
        .unwrap();
    let proposal = raw_message(
        &fork.group_id,
        proposal.tls_serialize_detached().unwrap(),
        "raw-openmls-proposal",
    );
    fork.settle(&[eviction, proposal]);
    assert_eq!(fork.state_of(&fork.eviction), MessageState::Processed);
    fork.settle(&[b2]);
    assert_eq!(fork.state_of(&fork.b2), MessageState::ConvergenceDeferred);

    fork.settle(&[b]);
    assert_eq!(fork.state_of(&fork.b2), MessageState::Processed);
    assert_eq!(fork.carol.epoch(&fork.group_id).unwrap(), EpochId(3));
}

/// Any member can send a commit that no state will ever authenticate. It costs
/// the group neither its sends nor its messages, and the horizon ends it
/// (mdk#962 had such a commit gate every send).
#[test]
fn a_forged_orphan_holds_nothing_back_and_expires_by_the_horizon() {
    let mut fork = Fork::new();
    let group_id = fork.group_id.clone();
    let a = fork.a.clone();
    fork.settle(&[a]);
    fork.carol.drain_events();

    let mut forged = fork.b2.clone();
    *forged.payload.last_mut().unwrap() ^= 0x01;
    let app = send_app(&mut fork.alice, &group_id, b"beside the forged commit");
    fork.settle(&[forged.clone(), app.clone()]);
    assert_eq!(fork.state_of(&forged), MessageState::ConvergenceDeferred);

    assert!(
        !fork
            .carol
            .has_pending_convergence_inputs(&group_id)
            .unwrap()
    );
    fork.carol
        .advance_convergence_inputs_until_settled(&group_id, fork.now_ms + 600_000)
        .unwrap();
    assert_eq!(fork.state_of(&app), MessageState::Processed);
    let payload = app_payload_for(&fork.carol, b"sent beside the forged commit");
    let sent = fork
        .carol
        .send(app_message(group_id.clone(), payload))
        .unwrap();
    assert!(matches!(sent, SendResult::ApplicationMessage { .. }));

    // Its source epoch is 2: it still waits at tip 7 and is stale at tip 8.
    for tip in 3..=8 {
        assert_eq!(fork.state_of(&forged), MessageState::ConvergenceDeferred);
        let next = self_update(&mut fork.alice, &group_id);
        fork.settle(&[next]);
        assert_eq!(fork.carol.epoch(&group_id).unwrap(), EpochId(tip));
    }
    let next = self_update(&mut fork.alice, &group_id);
    fork.settle(&[next]);
    assert_eq!(fork.state_of(&forged), MessageState::EpochInvalidated);
}
