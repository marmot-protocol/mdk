//! Holds this device's own commits in a chat while an upload for it runs
//! (mdk#4161).
//!
//! A media upload is encrypted with its group's epoch, and a large one runs
//! for minutes. A key rotation this device commits meanwhile makes it encrypt
//! and upload everything again. Maintenance therefore waits until the upload's
//! message is encrypted. Only the self-update, group upgrade and activation
//! commits of [`marmot_session`]'s maintenance wait: what a user asks for does
//! not, nor does removing a device, and another member's commit still
//! overtakes the upload.
//!
//! The hold is bounded per chat, not per upload, so a chat that uploads all
//! the time still rotates its keys. It lives in memory, as the uploads do.
use cgka_traits::{EpochState, GroupId, MaintenancePhase, MaintenanceTrigger, Timestamp};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

/// How long a chat's uploads hold its commits, as the session holds a rotation
/// for an undelivered commit. The largest file at the slowest rate an upload
/// may have takes about as long.
pub(super) const UPLOAD_HOLD_SECS: u64 = 60 * 60;

/// How long a chat stays held after an upload whose references the host sends
/// itself: its message is admitted and encrypted a moment later. Also how long
/// a chat's uploads and that wait must be over before its next upload starts a
/// new hold, so that a waiting commit gets its turn.
pub(super) const UPLOAD_SETTLE_SECS: u64 = 60;

/// A chat's uploads that share one bound: each of them started less than
/// [`UPLOAD_SETTLE_SECS`] after `settled_at` of those before it.
#[derive(Clone, Copy, Debug)]
struct UploadRun {
    since: u64,
    in_flight: usize,
    /// When the last upload ended. Read only while none is in flight.
    ended_at: u64,
    /// When references left to the host no longer hold the chat; no earlier
    /// than `ended_at`.
    settled_at: u64,
}

impl UploadRun {
    /// Whether the run is over at `now`, so that another upload starts a new
    /// one. Also when the clock went back to before its end.
    fn is_over(&self, now: u64) -> bool {
        let over_at = self.settled_at.saturating_add(UPLOAD_SETTLE_SECS);
        self.in_flight == 0 && !(self.ended_at..over_at).contains(&now)
    }

    /// The second this chat's commits wait for, if they wait at `now`.
    fn held_until(&self, now: u64) -> Option<u64> {
        let bound = self.since.saturating_add(UPLOAD_HOLD_SECS);
        let (from, until) = if self.in_flight > 0 {
            (self.since, bound)
        } else {
            (self.since.max(self.ended_at), bound.min(self.settled_at))
        };
        (from..until).contains(&now).then_some(until)
    }
}

/// The chats this account uploads for.
#[derive(Clone, Default)]
pub(crate) struct UploadHolds(Arc<Mutex<HashMap<GroupId, UploadRun>>>);

impl UploadHolds {
    fn runs(&self) -> std::sync::MutexGuard<'_, HashMap<GroupId, UploadRun>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds an upload whose run began at `since` to `group`'s run, which then
    /// began no later either, or to a new one.
    fn enter(&self, group: &GroupId, since: u64, now: u64) {
        let mut runs = self.runs();
        runs.retain(|_, run| !run.is_over(now));
        let run = runs.entry(group.clone()).or_insert(UploadRun {
            since,
            in_flight: 0,
            ended_at: now,
            settled_at: now,
        });
        run.since = run.since.min(since);
        run.in_flight += 1;
    }

    fn leave(&self, group: &GroupId, now: u64, handed_over: bool) {
        if let Some(run) = self.runs().get_mut(group) {
            run.in_flight = run.in_flight.saturating_sub(1);
            run.ended_at = now;
            let wait = if handed_over { UPLOAD_SETTLE_SECS } else { 0 };
            // Later than the longest wait from now only when the clock went back.
            let latest = now.saturating_add(UPLOAD_SETTLE_SECS);
            run.settled_at = run.settled_at.clamp(now.saturating_add(wait), latest);
        }
    }

    fn held(&self, now: u64) -> Vec<(GroupId, Timestamp)> {
        self.runs()
            .iter()
            .filter_map(|(group, run)| Some((group.clone(), Timestamp(run.held_until(now)?))))
            .collect()
    }
}

/// One upload's part in its chat's hold, from before its bodies are encrypted
/// until its message is. Dropping it ends that part, however the upload ended.
pub(crate) struct UploadHold {
    holds: UploadHolds,
    app: crate::MarmotApp,
    group: GroupId,
    handed_over: bool,
}

impl UploadHold {
    pub(super) fn new(holds: UploadHolds, app: crate::MarmotApp, group: GroupId) -> Self {
        let now = app.wall_now_seconds();
        holds.enter(&group, now, now);
        Self {
            holds,
            app,
            group,
            handed_over: false,
        }
    }

    /// The upload goes on in `group`, which replaced its chat's group. The
    /// chat's bound goes on as well.
    pub(super) fn move_to(&mut self, group: &GroupId) {
        if self.group == *group {
            return;
        }
        let now = self.app.wall_now_seconds();
        let since = self.holds.runs().get(&self.group).map(|run| run.since);
        self.holds.enter(group, since.unwrap_or(now), now);
        self.holds.leave(&self.group, now, false);
        self.group = group.clone();
    }

    /// The upload ends with its references left to the host, which sends them
    /// itself.
    pub(super) fn hand_over(&mut self) {
        self.handed_over = true;
    }
}

impl Drop for UploadHold {
    fn drop(&mut self) {
        let now = self.app.wall_now_seconds();
        self.holds.leave(&self.group, now, self.handed_over);
    }
}

impl super::AppClient {
    /// The chats whose maintenance commits wait for an upload, each with the
    /// second it stops waiting.
    ///
    /// Leaves out a chat whose own commit is still being published, which
    /// overtook the upload already and is to go out soon, and one whose user
    /// asked for the key rotation.
    pub(super) fn upload_held_groups(&self) -> Vec<(GroupId, Timestamp)> {
        let mut held = self.upload_holds.held(self.wall_now_seconds());
        held.retain(|(group, _)| {
            matches!(
                self.runtime.epoch_state(group),
                Some(EpochState::Stable { .. })
            ) && !self.user_asked_for_rotation(group)
        });
        held
    }

    /// Whether `group` has an open key rotation its user asked for. One that
    /// cannot be read now fails the maintenance that reads it next.
    fn user_asked_for_rotation(&self, group: &GroupId) -> bool {
        self.runtime
            .maintenance_obligations_for_group(group)
            .is_ok_and(|obligations| {
                obligations.iter().any(|obligation| {
                    (obligation.trigger == MaintenanceTrigger::Manual
                        || self.requested_rotations.get(group) == Some(&obligation.id))
                        && !matches!(
                            obligation.phase,
                            MaintenancePhase::Complete | MaintenancePhase::Failed
                        )
                })
            })
    }
}

/// Adds `uploads` to `held`, with one entry per group that ends with the later
/// hold.
pub(super) fn merge_holds(
    held: &mut Vec<(GroupId, Timestamp)>,
    uploads: Vec<(GroupId, Timestamp)>,
) {
    for (group, until) in uploads {
        match held.iter_mut().find(|(other, _)| *other == group) {
            Some((_, other)) => *other = until.max(*other),
            None => held.push((group, until)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(byte: u8) -> GroupId {
        GroupId::new(vec![byte; 16])
    }

    fn until(holds: &UploadHolds, now: u64) -> Option<u64> {
        holds.held(now).first().map(|(_, until)| until.0)
    }

    /// Uploads that follow each other share one bound, and the next hold
    /// starts only after a pause in which a waiting commit runs.
    #[test]
    fn uploads_in_a_row_share_one_bound() {
        let holds = UploadHolds::default();
        holds.enter(&group(1), 1_000, 1_000);
        assert_eq!(until(&holds, 1_000), Some(4_600));
        holds.leave(&group(1), 2_000, false);
        assert_eq!(until(&holds, 2_000), None, "its message is sent");
        holds.enter(&group(1), 2_059, 2_059);
        assert_eq!(until(&holds, 2_059), Some(4_600));
        holds.enter(&group(1), 2_100, 2_100);
        holds.leave(&group(1), 2_200, false);
        assert_eq!(until(&holds, 2_200), Some(4_600), "one is still in flight");
        assert_eq!(until(&holds, 4_599), Some(4_600));
        assert_eq!(until(&holds, 4_600), None);
        holds.leave(&group(1), 5_000, true);
        assert_eq!(until(&holds, 5_000), None, "the bound is spent");
        holds.enter(&group(1), 5_059, 5_059);
        assert_eq!(until(&holds, 5_059), None);
        holds.leave(&group(1), 5_060, false);
        holds.enter(&group(1), 5_120, 5_120);
        assert_eq!(until(&holds, 5_120), Some(8_720));
    }

    /// References left to the host hold for a moment longer, within the bound,
    /// and a waiting commit still gets its turn after that.
    #[test]
    fn handed_over_references_hold_for_a_moment() {
        let holds = UploadHolds::default();
        holds.enter(&group(1), 1_000, 1_000);
        holds.leave(&group(1), 1_010, true);
        assert_eq!(until(&holds, 1_069), Some(1_070));
        assert_eq!(until(&holds, 1_070), None);
        holds.enter(&group(1), 1_129, 1_129);
        assert_eq!(until(&holds, 1_129), Some(4_600));
        holds.leave(&group(1), 4_550, true);
        assert_eq!(until(&holds, 4_550), Some(4_600));
        holds.enter(&group(1), 4_670, 4_670);
        assert_eq!(until(&holds, 4_670), Some(8_270));
    }

    /// A clock set back does not make a hold last longer.
    #[test]
    fn a_clock_set_back_ends_the_hold() {
        let holds = UploadHolds::default();
        holds.enter(&group(1), 9_000, 9_000);
        assert_eq!(until(&holds, 5_000), None);
        holds.leave(&group(1), 5_000, true);
        assert_eq!(until(&holds, 5_000), None);
        holds.enter(&group(1), 4_000, 4_000);
        assert_eq!(until(&holds, 4_000), Some(7_600));
        holds.leave(&group(1), 4_500, true);
        assert_eq!(until(&holds, 4_499), None);
        assert_eq!(until(&holds, 4_500), Some(4_560));

        holds.enter(&group(2), 1_000, 1_000);
        holds.enter(&group(2), 1_000, 1_000);
        holds.leave(&group(2), 3_000, true);
        holds.leave(&group(2), 2_000, true);
        assert_eq!(until(&holds, 1_999), None);
        assert_eq!(until(&holds, 2_000), Some(2_060));

        holds.enter(&group(3), 9_000, 9_000);
        holds.leave(&group(3), 5_000, false);
        holds.enter(&group(3), 5_010, 5_010);
        assert_eq!(until(&holds, 5_010), Some(8_610));
    }

    /// A chat that moved to another group keeps its bound there, also when an
    /// upload began there meanwhile.
    #[test]
    fn an_upload_moves_with_its_chat() {
        let dir = tempfile::tempdir().unwrap();
        let clock = crate::test_support::ManualSessionClock::new(0, 1_000_000);
        let app = crate::MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_session_clock_for_test(clock.clone());
        let holds = UploadHolds::default();
        let mut hold = UploadHold::new(holds.clone(), app.clone(), group(1));
        clock.advance_secs(100);
        let other = UploadHold::new(holds.clone(), app, group(2));
        hold.move_to(&group(2));
        assert_eq!(holds.held(1_100), vec![(group(2), Timestamp(4_600))]);
        hold.move_to(&group(2));
        drop(hold);
        drop(other);
        assert!(holds.held(1_100).is_empty());
    }

    /// A group both holds name appears once, with the later end.
    #[test]
    fn merged_holds_end_with_the_later_one() {
        let mut held = vec![(group(1), Timestamp(10)), (group(2), Timestamp(30))];
        merge_holds(
            &mut held,
            vec![
                (group(1), Timestamp(20)),
                (group(2), Timestamp(20)),
                (group(3), Timestamp(20)),
            ],
        );
        let ends = [(1, 20), (2, 30), (3, 20)];
        assert_eq!(
            held,
            ends.map(|(byte, end)| (group(byte), Timestamp(end)))
                .to_vec()
        );
    }
}
