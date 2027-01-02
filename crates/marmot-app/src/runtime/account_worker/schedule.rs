//! The account worker's own deadlines (mdk#2923, mdk#3265). Every maintenance
//! job, session maintenance included, runs when an event wakes it or a deadline
//! comes; there is no fixed 15 s polling tick. Recovery and post-join re-arm
//! at [`RETRY_WHILE_OWED`] while they still have work, and with none they rest
//! until a wake. A pass arms the deadline its data gives (see [`Schedule::arm`]).
use std::time::Duration;
use tokio::time::Instant;

/// How soon a job that still has work after it ran runs again: the
/// maintenance tick's cadence, so nothing waits longer than it did.
pub(crate) const RETRY_WHILE_OWED: Duration = Duration::from_secs(15);

/// The longest the worker sleeps toward a wall-clock time before it looks
/// again. Its clock stops while the device is suspended and wall time does
/// not, so a longer sleep could wake long after the time it aimed at.
pub(crate) const LONGEST_WALL_SLEEP: Duration = Duration::from_secs(15 * 60);

/// When, by the worker's clock, to look again for work due at unix second
/// `at`: then, or in at most [`LONGEST_WALL_SLEEP`], so a suspend delays it
/// by no more than that once the device runs again.
pub(super) fn wall_deadline(at: u64, now_wall: u64, now: Instant) -> Instant {
    now + Duration::from_secs(at.saturating_sub(now_wall)).min(LONGEST_WALL_SLEEP)
}

/// Work the schedule drives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Job {
    /// The recovery seam (`refresh_recovery_at_seam`).
    Recovery,
    /// Post-join history collection (`advance_post_join_maintenance_subscriptions`).
    PostJoin,
    /// The attachment pass (`attachments::schedule`).
    AttachmentPass,
    /// The avatar pass (identity avatars and avatar acquisition).
    AvatarPass,
    /// The chat presentation pass.
    PresentationPass,
    /// Publishing app-owned local submissions (its own wake and retry).
    LocalSubmission,
    /// The content-report backfill, until it finishes.
    ContentBackfill,
    /// Legacy message promotion, until it finishes.
    LegacyPromotion,
    /// Device pairing timers, while pairing state exists.
    DevicePairing,
    /// The one-time compaction and the housekeeping batch.
    Housekeeping,
    /// The KeyPackage maintenance catch-up.
    KeyPackageCatchUp,
    /// Push join windows, owed announces and repair asks.
    Push,
    /// History uploads, fetches, backup passes and restores.
    HistoryDispatch,
    /// Out-of-band external ratchet-tree fetches and expiry sweeps.
    RatchetTreeFetch,
    /// Outbound external ratchet-tree Blossom custody, repair, and expiry (`#3516` PR 5).
    RatchetTreeCustody,
    /// Session maintenance (`run_due_maintenance`), at the earliest time its
    /// data gives (mdk#3265).
    SessionMaintenance,
    /// The relay-config update's retry after the account was not active.
    RelayConfig,
}

impl Job {
    pub(super) const ALL: [Self; 17] = [
        Self::Recovery,
        Self::PostJoin,
        Self::AttachmentPass,
        Self::AvatarPass,
        Self::PresentationPass,
        Self::LocalSubmission,
        Self::ContentBackfill,
        Self::LegacyPromotion,
        Self::DevicePairing,
        Self::Housekeeping,
        Self::KeyPackageCatchUp,
        Self::Push,
        Self::HistoryDispatch,
        Self::RatchetTreeFetch,
        Self::RatchetTreeCustody,
        Self::SessionMaintenance,
        Self::RelayConfig,
    ];

    const fn index(self) -> usize {
        self as usize
    }
}

#[derive(Debug, Default)]
struct JobState {
    /// An event created work for it; it runs on the worker's next turn.
    woken: bool,
    /// When it runs again on its own, by the worker's clock.
    deadline: Option<Instant>,
    /// When it runs again on its own, in unix seconds, for work whose time
    /// is stored as wall time: the worker looks again at least every
    /// [`LONGEST_WALL_SLEEP`] and runs it once wall time reaches it.
    wall: Option<u64>,
}

/// The deadlines and pending wakes of one account worker's jobs.
#[derive(Debug)]
pub(super) struct Schedule {
    jobs: [JobState; Job::ALL.len()],
}

impl Schedule {
    /// A worker that just opened runs each job once: what an earlier process
    /// left owed is rebuilt from the data, then each job arms its own deadline.
    pub(super) fn opened() -> Self {
        Self {
            jobs: std::array::from_fn(|_| JobState {
                woken: true,
                ..JobState::default()
            }),
        }
    }

    fn state(&mut self, job: Job) -> &mut JobState {
        &mut self.jobs[job.index()]
    }

    fn get(&self, job: Job) -> &JobState {
        &self.jobs[job.index()]
    }

    /// An event created work for `job`.
    pub(super) fn wake(&mut self, job: Job) {
        self.state(job).woken = true;
    }

    /// `job` ran, from the schedule or from a seam that runs it inline. It
    /// runs again after [`RETRY_WHILE_OWED`] while it still has work, and
    /// otherwise only on a wake.
    pub(super) fn ran(&mut self, job: Job, still_owed: bool, now: Instant) {
        let state = self.state(job);
        state.woken = false;
        state.deadline = still_owed.then(|| now + RETRY_WHILE_OWED);
        state.wall = None;
    }

    /// `job` runs next at `at` on its own, or only on a wake when `None`. A
    /// pass arms what its data gives after a run that left nothing to repeat
    /// at once.
    pub(super) fn arm(&mut self, job: Job, at: Option<Instant>) {
        self.arm_timed(job, at, None, 0, Instant::now());
    }

    /// [`Self::arm`] for a time stored as wall time, unix second `at`. One
    /// already past retries in 15 s, so work due but not taken waits for its
    /// retry, not a busy loop.
    pub(super) fn arm_wall(&mut self, job: Job, at: Option<u64>, now_wall: u64, now: Instant) {
        self.arm_timed(job, None, at, now_wall, now);
    }

    /// `job` runs next at the earlier of `at`, by the worker's clock, and
    /// `wall`, a unix second; `None` for both waits for a wake.
    pub(super) fn arm_timed(
        &mut self,
        job: Job,
        at: Option<Instant>,
        wall: Option<u64>,
        now_wall: u64,
        now: Instant,
    ) {
        let (at, wall) = match wall {
            Some(wall) if wall <= now_wall => {
                let retry = now + RETRY_WHILE_OWED;
                (Some(at.map_or(retry, |at| at.min(retry))), None)
            }
            wall => (at, wall),
        };
        let state = self.state(job);
        state.woken = false;
        state.deadline = at;
        state.wall = wall;
    }

    /// When the worker next has a job to run, or to look again: now for a
    /// woken one, else the earliest deadline, a wall time at most
    /// [`LONGEST_WALL_SLEEP`] ahead. `None` when every job rests.
    pub(super) fn next_at(&self, now: Instant, now_wall: u64) -> Option<Instant> {
        Job::ALL
            .into_iter()
            .filter_map(|job| self.next_for_job_at(job, now, now_wall))
            .min()
    }

    pub(super) fn next_for_job_at(&self, job: Job, now: Instant, now_wall: u64) -> Option<Instant> {
        let state = self.get(job);
        if state.woken {
            return Some(now);
        }
        let wall = state.wall.map(|at| wall_deadline(at, now_wall, now));
        state.deadline.into_iter().chain(wall).min()
    }

    /// Whether an event woke `job` and it has not run since.
    #[cfg(test)]
    pub(super) fn woken(&self, job: Job) -> bool {
        self.get(job).woken
    }

    /// Whether `job` has a wake or a deadline pending.
    pub(super) fn pending(&self, job: Job) -> bool {
        let state = self.get(job);
        state.woken || state.deadline.is_some() || state.wall.is_some()
    }

    /// Whether `job` has a wake or a monotonic deadline pending (excluding a
    /// far-future wall-clock wait).
    pub(super) fn has_active_deadline(&self, job: Job) -> bool {
        let state = self.get(job);
        state.woken || state.deadline.is_some()
    }

    /// The monotonic deadline currently armed for `job`, if any.
    pub(super) fn monotonic_deadline(&self, job: Job) -> Option<Instant> {
        self.get(job).deadline
    }

    /// The wall-clock unix second currently armed for `job`, if any.
    pub(super) fn wall_deadline(&self, job: Job) -> Option<u64> {
        self.get(job).wall
    }

    /// Move `job`'s monotonic deadline no later than `at` without clearing a
    /// pending wake or moving an existing earlier deadline later.
    pub(super) fn arm_earlier(&mut self, job: Job, at: Instant) {
        let state = self.state(job);
        if state.woken {
            return;
        }
        state.deadline = Some(state.deadline.map_or(at, |cur| cur.min(at)));
    }

    /// Ensure `job`'s wall-clock wait is no later than `wall` without waking
    /// it early or disturbing an active wake or monotonic deadline.
    pub(super) fn arm_wall_earlier(&mut self, job: Job, wall: u64, now_wall: u64, now: Instant) {
        let state = self.state(job);
        if state.woken {
            return;
        }
        if wall <= now_wall {
            let retry = now + RETRY_WHILE_OWED;
            state.deadline = Some(state.deadline.map_or(retry, |at| at.min(retry)));
            state.wall = None;
        } else {
            state.wall = Some(state.wall.map_or(wall, |cur| cur.min(wall)));
        }
    }

    /// Whether `job` should run now.
    pub(super) fn due(&self, job: Job, now: Instant, now_wall: u64) -> bool {
        let state = self.get(job);
        state.woken
            || state.deadline.is_some_and(|deadline| deadline <= now)
            || state.wall.is_some_and(|wall| wall <= now_wall)
    }

    /// Whether at least one job should run now.
    pub(super) fn has_due(&self, now: Instant, now_wall: u64) -> bool {
        Job::ALL.into_iter().any(|job| self.due(job, now, now_wall))
    }

    /// Move `job`'s deadline to `at`, by the worker's clock, and its wall
    /// time to `wall`, keeping a pending wake. Session maintenance re-reads
    /// its due time after other work, which must not cancel a wake already
    /// set (mdk#3265).
    pub(super) fn reschedule(&mut self, job: Job, at: Option<Instant>, wall: Option<u64>) {
        let state = self.state(job);
        state.deadline = at;
        state.wall = wall;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wall clock the tests read, in unix seconds.
    const WALL: u64 = 1_000_000;

    /// An opened worker runs each job once; one that still has work re-arms
    /// 15 s later, and one with none rests until a wake.
    #[test]
    fn a_job_reruns_after_15_s_while_owed_and_rests_otherwise() {
        let now = Instant::now();
        let mut schedule = Schedule::opened();
        assert_eq!(schedule.next_at(now, WALL), Some(now));
        assert!(Job::ALL.into_iter().all(|job| schedule.due(job, now, WALL)));
        for job in Job::ALL {
            if !matches!(job, Job::Recovery | Job::PostJoin) {
                schedule.arm(job, None);
            }
        }

        schedule.ran(Job::Recovery, true, now);
        schedule.ran(Job::PostJoin, false, now);
        assert!(!schedule.due(Job::Recovery, now, WALL));
        assert!(!schedule.due(Job::PostJoin, now, WALL));
        assert_eq!(
            schedule.next_at(now, WALL),
            Some(now + Duration::from_secs(15))
        );
        assert!(schedule.due(Job::Recovery, now + Duration::from_secs(15), WALL));
        assert!(!schedule.due(Job::PostJoin, now + Duration::from_secs(3600), WALL));

        schedule.ran(Job::Recovery, false, now);
        assert_eq!(schedule.next_at(now, WALL), None, "every job rests");
        schedule.wake(Job::PostJoin);
        assert_eq!(schedule.next_at(now, WALL), Some(now));
        assert!(schedule.due(Job::PostJoin, now, WALL));
    }

    /// Work stored as wall time runs once wall time reaches it, not before,
    /// and the worker looks again at least every 15 minutes, so a suspend
    /// delays it by no more than that.
    #[test]
    fn wall_time_work_runs_when_wall_time_reaches_it() {
        let now = Instant::now();
        let mut schedule = Schedule::opened();
        for job in Job::ALL {
            schedule.arm(job, None);
        }
        schedule.arm_wall(Job::HistoryDispatch, Some(WALL + 3_600), WALL, now);
        let first_wake = now + Duration::from_secs(900);
        assert_eq!(schedule.next_at(now, WALL), Some(first_wake));
        assert!(!schedule.due(Job::HistoryDispatch, first_wake, WALL + 900));
        // An hour asleep: the worker's clock moved 15 minutes, wall time an
        // hour.
        assert!(schedule.due(Job::HistoryDispatch, first_wake, WALL + 3_600));
        // One already past retries in 15 s, never at once.
        schedule.arm_wall(Job::HistoryDispatch, Some(WALL - 5), WALL, now);
        assert!(!schedule.due(Job::HistoryDispatch, now, WALL));
        assert_eq!(
            schedule.next_at(now, WALL),
            Some(now + Duration::from_secs(15))
        );
    }

    /// Re-reading a job's due time moves its deadline without clearing a
    /// pending wake.
    #[test]
    fn reschedule_preserves_a_pending_wake() {
        let now = Instant::now();
        let job = Job::SessionMaintenance;
        let mut schedule = Schedule::opened();
        schedule.reschedule(job, None, Some(WALL + 600));
        assert!(schedule.due(job, now, WALL), "a re-read keeps the wake");
    }

    /// `arm_earlier` never clears a pending wake, arms an unset deadline, and
    /// only moves an existing deadline earlier.
    #[test]
    fn arm_earlier_preserves_wakes_and_only_pulls_deadlines_forward() {
        let now = Instant::now();
        let mut schedule = Schedule::opened();
        for job in Job::ALL {
            schedule.arm(job, None);
        }
        // Preserves a pending wake.
        schedule.wake(Job::Push);
        schedule.arm_earlier(Job::Push, now + Duration::from_secs(3));
        assert!(schedule.woken(Job::Push));
        assert_eq!(schedule.next_for_job_at(Job::Push, now, WALL), Some(now));

        // Arms an unset deadline, pulls a later one forward, ignores a later one.
        schedule.arm(Job::Push, None);
        schedule.arm_earlier(Job::Push, now + Duration::from_secs(15));
        assert_eq!(
            schedule.next_for_job_at(Job::Push, now, WALL),
            Some(now + Duration::from_secs(15))
        );
        schedule.arm_earlier(Job::Push, now + Duration::from_secs(3));
        assert_eq!(
            schedule.next_for_job_at(Job::Push, now, WALL),
            Some(now + Duration::from_secs(3))
        );
        schedule.arm_earlier(Job::Push, now + Duration::from_secs(10));
        assert_eq!(
            schedule.next_for_job_at(Job::Push, now, WALL),
            Some(now + Duration::from_secs(3))
        );
    }
}
