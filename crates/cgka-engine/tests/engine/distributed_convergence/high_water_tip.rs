//! The rollback horizon is measured from the group's monotone
//! `high_water_tip_epoch`, not from the canonical tip, which falls when a
//! witness-boosted branch beats a deeper one (protocol-core/convergence.md,
//! "Eligibility"; foundation/conformance.md, scenarios 10 and 11). Scenario
//! 10's late child of a losing branch whose fork left the horizon is not
//! covered: see "Known gap" in `distributed-convergence.md`.
//!
//! The fixture is the specification's own case: canonical `0..6`, then
//! `Y = C(6->7), C(7->8)` without witnesses and `X = C(6->7')` with a witness
//! quorum at `7'`, so the tip falls `8 -> 7'`.

use super::*;

const EPOCH_TWO_IMAGE: &str = "epoch-two-image";

/// The commits of the specification's tip-fall case, and an observer at tip 6.
struct TipFall {
    /// The observer under test.
    carol: Engine<SqliteAccountStorage>,
    storage: SqliteAccountStorage,
    group_id: GroupId,
    /// At the tip of `Y`.
    alice: Engine<SqliteAccountStorage>,
    /// `C(6->7), C(7->8)`.
    y: Vec<TransportMessage>,
    /// `C(6->7')`, then one application from each of two accounts at `7'`.
    x: Vec<TransportMessage>,
    /// `C(2->3'') .. C(8''->9'')`, from a member who left the group's history
    /// at epoch 2.
    z: Vec<TransportMessage>,
    /// An application of epoch 2, delivered to nobody yet.
    app_at_two: TransportMessage,
    now_ms: u64,
}

impl TipFall {
    fn at_tip_six() -> Self {
        let mut alice = client(b"alice");
        let mut bob = client(b"bob");
        let mut dave = client(b"dave");
        let mut zed = client(b"zed");
        let (mut carol, storage) = client_and_storage(b"carol");
        let group_id = joined_group(
            "high-water-tip",
            vec![],
            &mut alice,
            &mut [&mut bob, &mut dave, &mut zed, &mut carol],
        );
        assert_eq!(high_water_tip(&storage, &group_id), EpochId(1));

        let mut now_ms = 1_000_000;
        let first = self_update(&mut alice, &group_id);
        for member in [&mut bob, &mut dave, &mut zed, &mut carol] {
            apply_commit_at(member, &group_id, first.clone(), now_ms, now_ms + 500_000);
        }
        storage
            .create_group_state_snapshot(&group_id, EPOCH_TWO_IMAGE)
            .unwrap();
        let app_at_two = send_app(&mut zed, &group_id, b"epoch two");
        let z = (2..9).map(|_| self_update(&mut zed, &group_id)).collect();
        for _ in 2..6 {
            let commit = self_update(&mut alice, &group_id);
            now_ms += 1_000_000;
            for member in [&mut bob, &mut dave, &mut carol] {
                apply_commit_at(member, &group_id, commit.clone(), now_ms, now_ms + 500_000);
            }
        }
        let y = (6..8).map(|_| self_update(&mut alice, &group_id)).collect();
        let mut x = vec![self_update(&mut bob, &group_id)];
        now_ms += 1_000_000;
        apply_commit_at(&mut dave, &group_id, x[0].clone(), now_ms, now_ms + 500_000);
        x.push(send_app(&mut bob, &group_id, b"seven prime, from bob"));
        x.push(send_app(&mut dave, &group_id, b"seven prime, from dave"));
        let group = Self {
            carol,
            storage,
            group_id,
            alice,
            y,
            x,
            z,
            app_at_two,
            now_ms,
        };
        group.assert_tips(6, 6);
        group
    }

    /// Canonical tip `7'`, high-water tip 8.
    fn fallen() -> Self {
        let mut group = Self::at_tip_six();
        let (y, x) = (group.y.clone(), group.x.clone());
        group.settle(&y);
        group.assert_tips(8, 8);
        group.settle(&x);
        group.assert_tips(7, 8);
        group
    }

    /// Buffer `messages` for one pass, which stays open.
    fn buffer(&mut self, messages: &[TransportMessage]) {
        self.now_ms += 1_000_000;
        for message in messages {
            buffer_at(
                &mut self.carol,
                &self.group_id,
                message.clone(),
                self.now_ms,
            );
        }
    }

    /// Resolve `messages`, and whatever is already buffered, in one pass.
    fn settle(&mut self, messages: &[TransportMessage]) {
        self.buffer(messages);
        // The first call after a restart only moves an open pass's deadlines
        // onto the new clock.
        converge_at(&mut self.carol, &self.group_id, self.now_ms + 400_000);
        let result = converge_at(&mut self.carol, &self.group_id, self.now_ms + 500_000);
        assert_eq!(result.convergence_status, ConvergenceStatus::Settled);
    }

    /// Close and reopen the observer over its own storage.
    fn restart(&mut self) {
        self.carol = build_client_with_storage(b"carol", self.storage.clone());
        self.carol.hydrate_stable_groups_from_storage().unwrap();
        self.carol.ensure_hydrated(&self.group_id).unwrap();
    }

    /// What a build that did not record the field leaves behind.
    fn forget_high_water_tip(&self) {
        self.storage
            .execute_batch_for_test("DELETE FROM cgka_group_high_water_tips;")
            .unwrap();
    }

    /// Put back epoch 2's state as a client that never pruned still holds it.
    /// `C(2->3'')` is the one late commit that could be replayed from it.
    fn keep_epoch_two(&self) {
        let storage = &self.storage;
        storage
            .create_group_state_snapshot(&self.group_id, "now")
            .unwrap();
        storage
            .rollback_group_state_to_snapshot(&self.group_id, EPOCH_TWO_IMAGE)
            .unwrap();
        storage
            .create_group_state_snapshot(&self.group_id, "openmls-retained-anchor-2")
            .unwrap();
        storage
            .rollback_group_state_to_snapshot(&self.group_id, "now")
            .unwrap();
        storage
            .release_group_snapshot(&self.group_id, "now")
            .unwrap();
    }

    #[track_caller]
    fn assert_tips(&self, canonical: u64, high_water: u64) {
        assert_eq!(
            (
                self.carol.epoch(&self.group_id).unwrap(),
                high_water_tip(&self.storage, &self.group_id)
            ),
            (EpochId(canonical), EpochId(high_water)),
            "(canonical tip, high-water tip)"
        );
    }

    fn state_of(&self, message: &TransportMessage) -> MessageState {
        self.storage
            .get_message(&content_id(message))
            .unwrap()
            .state
    }

    fn is_unrecoverable(&self) -> bool {
        self.storage
            .get_group(&self.group_id)
            .unwrap()
            .unrecoverable
    }
}

#[track_caller]
fn high_water_tip(storage: &SqliteAccountStorage, group_id: &GroupId) -> EpochId {
    storage
        .high_water_tip_epoch(group_id)
        .unwrap()
        .expect("a loaded group records its high-water tip")
}

/// The losing branch counts, so the order in which passes met the branches does
/// not show in either epoch.
#[test]
fn every_pass_order_settles_the_tip_fall_at_the_same_tip_and_high_water_tip() {
    for order in ["y-then-x", "x-then-y", "one-pass"] {
        let mut group = TipFall::at_tip_six();
        let (y, x) = (group.y.clone(), group.x.clone());
        match order {
            "y-then-x" => {
                group.settle(&y);
                group.settle(&x);
            }
            "x-then-y" => {
                group.settle(&x);
                group.assert_tips(7, 7);
                group.settle(&y);
            }
            _ => group.settle(&[y, x].concat()),
        }
        group.assert_tips(7, 8);
        group.restart();
        group.assert_tips(7, 8);
    }
}

/// Without the high-water tip, epoch 2 is back inside the horizon at tip `7'`
/// although it was pruned at tip 8, and its late commit halts the group as
/// `MissingRetainedAnchor`.
#[test]
fn a_late_branch_from_a_pruned_epoch_is_stale_after_the_tip_falls() {
    for lazy_pruner in [false, true] {
        let mut group = TipFall::fallen();
        if lazy_pruner {
            group.keep_epoch_two();
        }
        let retained = group.storage.list_group_snapshots(&group.group_id).unwrap();
        assert_eq!(
            retained.contains(&"openmls-retained-anchor-2".to_string()),
            lazy_pruner
        );

        let z = group.z.clone();
        let outcome = group.carol.ingest(z[0].clone()).unwrap();
        assert!(
            matches!(
                outcome,
                IngestOutcome::Stale {
                    reason: cgka_traits::ingest::StaleReason::AlreadyAtEpoch { .. }
                }
            ),
            "lazy pruner {lazy_pruner}: {outcome:?}"
        );
        // The commit was read and judged, not left unopened.
        assert_eq!(group.state_of(&z[0]), MessageState::Failed);
        group.settle(&z[1..]);
        group.assert_tips(7, 8);
        assert!(!group.is_unrecoverable());
        // The specification defers these. MDK ends a commit at once when it
        // fails against the state it holds for that epoch. Neither replays
        // them, and neither leaves them gating the group.
        for commit in &z[1..] {
            assert!(
                matches!(
                    group.state_of(commit),
                    MessageState::ConvergenceDeferred | MessageState::EpochInvalidated
                ),
                "{:?}",
                group.state_of(commit)
            );
        }

        // `Y` still forks inside the horizon, so a late child of it is replayed
        // and wins.
        let late = self_update(&mut group.alice, &group.group_id);
        group.settle(&[late]);
        group.assert_tips(9, 9);
    }
}

/// OpenMLS can open epoch 2 again at tip `7'`, but it expired at tip 8.
#[test]
fn an_application_that_expired_before_the_tip_fell_stays_expired() {
    let mut group = TipFall::fallen();
    let late = group.app_at_two.clone();
    let outcome = group.carol.ingest(late).unwrap();
    assert!(
        matches!(
            outcome,
            IngestOutcome::Stale {
                reason: cgka_traits::ingest::StaleReason::BeyondAppRetention
            }
        ),
        "{outcome:?}"
    );
}

/// A group from a build without the field starts from what its settled passes
/// resolved, and the first load settles nothing by itself.
#[test]
fn updating_starts_the_high_water_tip_from_resolved_branches_only() {
    // An unresolved backlog does not count until its own pass settles.
    let mut group = TipFall::at_tip_six();
    let mut backlog = group.y.clone();
    backlog.extend((8..12).map(|_| self_update(&mut group.alice, &group.group_id)));
    group.buffer(&backlog);
    group.forget_high_water_tip();
    group.restart();
    group.assert_tips(6, 6);
    for commit in &backlog {
        assert_eq!(group.state_of(commit), MessageState::Created);
    }
    group.settle(&[]);
    group.assert_tips(12, 12);

    // A losing branch that a settled pass resolved does, though the tip fell.
    let mut group = TipFall::fallen();
    let pass = group.storage.convergence_pass(&group.group_id).unwrap();
    group.forget_high_water_tip();
    group.restart();
    group.assert_tips(7, 8);
    assert_eq!(
        group.storage.convergence_pass(&group.group_id).unwrap(),
        pass,
        "updating opens no pass"
    );

    // The same branch in the batch of an interrupted pass does not.
    let mut group = TipFall::at_tip_six();
    let (y, x) = (group.y.clone(), group.x.clone());
    group.settle(&x);
    group.buffer(&y);
    group.forget_high_water_tip();
    group.restart();
    group.assert_tips(7, 7);
    group.settle(&[]);
    group.assert_tips(7, 8);
}

/// The high-water tip found on updating can put a commit that the older build
/// had already admitted to its open pass outside the horizon. It is stale then,
/// and does not stay unresolved.
#[test]
fn updating_retires_an_admitted_commit_that_the_high_water_tip_expires() {
    let mut group = TipFall::fallen();
    let late = group.z[0].clone();
    // Without the field, the horizon falls with the tip and admits epoch 2.
    group.forget_high_water_tip();
    group.buffer(std::slice::from_ref(&late));
    assert_eq!(group.state_of(&late), MessageState::Created);
    let base_epoch = |group: &TipFall| {
        let pass = group.storage.convergence_pass(&group.group_id).unwrap();
        pass.unwrap().base_epoch
    };
    assert_eq!(base_epoch(&group), EpochId(7));

    group.restart();
    group.assert_tips(7, 8);
    converge_at(&mut group.carol, &group.group_id, group.now_ms + 500_000);
    assert_eq!(group.state_of(&late), MessageState::EpochInvalidated);
    assert!(!group.is_unrecoverable());
    group.assert_tips(7, 8);
}

/// Retiring what the raised horizon expires also retires the first commit of a
/// losing branch that forks at its edge, and with it the only proof of how high
/// that branch reached. A failure in between must leave both undone.
#[test]
fn a_failed_update_keeps_what_it_needs_to_find_the_high_water_tip_again() {
    let mut group = TipFall::at_tip_six();
    // `C(2->3'') .. C(7''->8'')` loses to the witnesses at `7'`.
    let losing = group.z[..6].to_vec();
    group.settle(&[losing.clone(), group.x.clone()].concat());
    group.assert_tips(7, 8);
    // At tip 7 an older build still holds epoch 2 and the commit from it.
    group.forget_high_water_tip();
    group.keep_epoch_two();
    group
        .storage
        .update_message_state(&content_id(&losing[0]), MessageState::ConvergenceDeferred)
        .unwrap();
    group
        .storage
        .execute_batch_for_test(
            "CREATE TRIGGER fail_high_water_tip BEFORE INSERT ON cgka_group_high_water_tips
             BEGIN SELECT RAISE(ABORT, 'injected'); END;",
        )
        .unwrap();
    let mut interrupted = build_client_with_storage(b"carol", group.storage.clone());
    interrupted.hydrate_stable_groups_from_storage().unwrap();
    assert!(interrupted.ensure_hydrated(&group.group_id).is_err());
    drop(interrupted);
    assert_eq!(
        group.state_of(&losing[0]),
        MessageState::ConvergenceDeferred
    );

    group
        .storage
        .execute_batch_for_test("DROP TRIGGER fail_high_water_tip;")
        .unwrap();
    group.restart();
    group.assert_tips(7, 8);
    assert_eq!(group.state_of(&losing[0]), MessageState::EpochInvalidated);
}
