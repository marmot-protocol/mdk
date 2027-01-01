//! Where a branch's witnesses start counting when the competing branches share
//! commits after the replay start (mdk#5127).
//!
//! A pass replays every candidate from the oldest epoch it still has to
//! revisit. Applications sent on commits that the candidates share after that
//! epoch say nothing about which branch members used. So members that hold the
//! same late fork must settle on the same branch, whether they were online or
//! offline, joined later, or still retain an older rival that already lost.

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Votes {
    /// Applications from two senders: a witness quorum.
    Quorum,
    /// The control: the same commits without the applications.
    None,
}

/// Every commit is a real OpenMLS commit from the epoch written before it:
///
/// ```text
/// 1 -> 2 [trunk votes] -> .. -> fork -> short tip [short votes]
/// |                              `----> long first -> long tip
/// `-> early rival
/// ```
struct LateFork {
    group_id: GroupId,
    early_rival: TransportMessage,
    trunk: Vec<TransportMessage>,
    fork: Vec<TransportMessage>,
    /// Joined with the last trunk commit, so its copy starts at the fork.
    newcomer: Engine<SqliteAccountStorage>,
    clock_ms: u64,
}

impl LateFork {
    fn new(
        fork_epoch: u64,
        trunk_votes: Votes,
        short_votes: Votes,
        receivers: &mut [Engine<SqliteAccountStorage>],
    ) -> Self {
        let mut alice = client(b"alice");
        let mut bob = client(b"bob");
        let mut carol = client(b"carol");
        let mut dave = client(b"dave");
        let mut erin = client(b"erin");
        let mut newcomer = client(b"newcomer");
        let mut members = vec![&mut bob, &mut carol, &mut dave, &mut erin];
        members.extend(receivers.iter_mut());
        let group_id = joined_group("late-fork", vec![], &mut alice, &mut members);
        assert_eq!(alice.epoch(&group_id).unwrap(), EpochId(1));

        let early_rival = self_update(&mut dave, &group_id);
        let mut clock_ms = 0;
        let mut trunk = Vec::new();
        for source_epoch in 1..fork_epoch {
            let commit = if source_epoch + 1 == fork_epoch {
                let package = newcomer.fresh_key_package().unwrap();
                let (commit, welcome) = invite_with_welcome(&mut alice, &group_id, package);
                join_raw(&mut newcomer, welcome).unwrap();
                route(commit, &group_id)
            } else {
                self_update(&mut alice, &group_id)
            };
            clock_ms += 1_000_000;
            for member in [&mut bob, &mut carol, &mut erin] {
                apply_commit_at(
                    member,
                    &group_id,
                    commit.clone(),
                    clock_ms,
                    clock_ms + 10_000,
                );
            }
            trunk.push(commit);
            if source_epoch == 1 && trunk_votes == Votes::Quorum {
                trunk.push(send_app(&mut bob, &group_id, b"trunk bob"));
                trunk.push(send_app(&mut carol, &group_id, b"trunk carol"));
            }
        }

        let short = self_update(&mut bob, &group_id);
        clock_ms += 1_000_000;
        apply_commit_at(
            &mut carol,
            &group_id,
            short.clone(),
            clock_ms,
            clock_ms + 10_000,
        );
        let mut fork = vec![short];
        if short_votes == Votes::Quorum {
            fork.push(send_app(&mut bob, &group_id, b"short bob"));
            fork.push(send_app(&mut carol, &group_id, b"short carol"));
        }
        fork.push(self_update(&mut erin, &group_id));
        fork.push(self_update(&mut erin, &group_id));
        Self {
            group_id,
            early_rival,
            trunk,
            fork,
            newcomer,
            clock_ms,
        }
    }

    /// Deliver one batch and run passes until nothing is pending.
    fn deliver(
        &mut self,
        receiver: &mut Engine<SqliteAccountStorage>,
        batch: impl IntoIterator<Item = TransportMessage>,
    ) {
        self.clock_ms += 1_000_000;
        for message in batch {
            buffer_at(receiver, &self.group_id, message, self.clock_ms);
        }
        for _ in 0..4 {
            self.clock_ms += 1_000_000;
            converge_at(receiver, &self.group_id, self.clock_ms);
        }
        assert!(
            !receiver
                .has_pending_convergence_inputs(&self.group_id)
                .unwrap()
        );
    }
}

/// The epoch each kind of member settles at, with nothing left to process.
fn settled_epochs(
    fork_epoch: u64,
    trunk_votes: Votes,
    short_votes: Votes,
) -> Vec<(&'static str, u64)> {
    let names = [
        "online",
        "online with early rival",
        "offline",
        "offline with early rival",
    ];
    let mut receivers = names.map(|name| client(name.as_bytes()));
    let mut story = LateFork::new(fork_epoch, trunk_votes, short_votes, &mut receivers);
    let (trunk, fork) = (story.trunk.clone(), story.fork.clone());
    for (name, receiver) in names.iter().zip(&mut receivers) {
        let rival = name
            .ends_with("early rival")
            .then(|| story.early_rival.clone());
        if name.starts_with("online") {
            for message in trunk.iter().cloned().chain(rival) {
                story.deliver(receiver, [message]);
            }
            assert_eq!(
                receiver.epoch(&story.group_id).unwrap(),
                EpochId(fork_epoch)
            );
            story.deliver(receiver, fork.clone());
        } else {
            let everything = trunk.iter().chain(&fork).cloned().chain(rival);
            story.deliver(receiver, everything);
        }
    }
    let mut newcomer = std::mem::replace(&mut story.newcomer, client(b"unused"));
    story.deliver(&mut newcomer, fork);

    names
        .into_iter()
        .zip(&receivers)
        .chain([("newcomer", &newcomer)])
        .map(|(name, receiver)| (name, receiver.epoch(&story.group_id).unwrap().0))
        .collect()
}

#[track_caller]
fn assert_all_settle_at(epochs: &[(&str, u64)], expected: u64) {
    assert!(
        epochs.iter().all(|(_, epoch)| *epoch == expected),
        "every member must settle at epoch {expected}: {epochs:?}"
    );
}

/// The short branch is one commit behind and has a quorum after the fork, so
/// it wins. Counting the trunk's quorum for both branches hides that.
#[test]
fn trunk_votes_do_not_hide_the_votes_cast_after_a_late_fork() {
    assert_all_settle_at(&settled_epochs(3, Votes::Quorum, Votes::Quorum), 4);
}

#[test]
fn votes_cast_after_a_late_fork_decide_it_when_the_trunk_has_none() {
    assert_all_settle_at(&settled_epochs(3, Votes::None, Votes::Quorum), 4);
}

/// Nobody voted after the fork, so the longer branch wins. The trunk's votes
/// are five epochs old at the short tip and expired at the long one; counting
/// them gives only the short branch a quorum.
#[test]
fn expiring_trunk_votes_do_not_pick_the_shorter_branch() {
    assert_all_settle_at(&settled_epochs(6, Votes::Quorum, Votes::None), 8);
}

#[test]
fn the_longer_branch_wins_a_late_fork_without_any_votes() {
    assert_all_settle_at(&settled_epochs(6, Votes::None, Votes::None), 8);
}
