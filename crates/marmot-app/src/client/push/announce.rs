//! Kind 447 announces (mdk#2611; push-notifications spec: "Announce"). A
//! device announces in a group once when its join window there ends, instead
//! of a plain self-update when it shares a new or changed record after the
//! window, and with the next group message it sends after the announce
//! interval has passed. Every announce owed is stored before it is sent, so
//! one the outbox drops or a restart interrupts is sent again.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use cgka_traits::GroupId;
use storage_sqlite::{AccountGroupPushGossipState, PushAnnounceRetryPlan};

/// Above this member count, join-window push announces scale their randomized
/// spread with group size beyond the small-group jitter window (mdk#2102).
const PUSH_JOIN_WINDOW_JITTER_THRESHOLD: usize = 10;
const PUSH_JOIN_WINDOW_JITTER_PER_MEMBER_MS: u64 = 3_000;
const PUSH_JOIN_WINDOW_JITTER_CAP_MS: u64 = 15 * 60 * 1_000;
/// Floor of the randomized join-window jitter when the window is wide enough
/// to accommodate it, ensuring announces do not echo at exact `T`.
const PUSH_JOIN_WINDOW_JITTER_MIN_MS: u64 = 1_000;
/// Cap on the base join window used when deriving the small-group jitter span
/// (`base / 4`, i.e. 15 s for the default 60 s join window).
const PUSH_JOIN_WINDOW_SMALL_BASE_CAP_MS: u64 = 120_000;
/// Sampling cadence while an open, join-completed push join window is actively
/// fetching, so short mobile foreground sessions (including mixed healthy/dead
/// relay groups after `catch_up_timeout`) durably persist progress before
/// suspension or termination (#4666).
const PUSH_JOIN_WINDOW_SAMPLE_MS: i64 = 2_000;
/// Default bounded retry delays after a kind 447 announce receives no peer
/// repair reply while at least one peer leaf still lacks a push record (#4666).
const PUSH_ANNOUNCE_RETRY_DELAYS: [Duration; 3] = [
    Duration::from_secs(2 * 60),
    Duration::from_secs(10 * 60),
    Duration::from_secs(30 * 60),
];

use super::PushGossipGate;
use crate::AppError;
use crate::client::AppClient;
use crate::notifications;

pub(super) enum PushShareTarget<'a> {
    V1(&'a notifications::GroupPushTokenRecord),
    V2 {
        stored: &'a notifications::StoredGroupPushTokenV2,
        server_key_id: [u8; 8],
    },
}

impl<'a> PushShareTarget<'a> {
    fn group_id_hex(&self) -> &'a str {
        match self {
            Self::V1(record) => &record.group_id_hex,
            Self::V2 { stored, .. } => &stored.record.group_id_hex,
        }
    }
}

/// How long a device's push join window lasts once its join completes, how
/// long it may go without announcing in a group it sends to, how it tells
/// that it can fetch, and how long each rank waits before a repair reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PushAnnounceTiming {
    /// T: at least one minute, so the adder's snapshot normally arrives before
    /// the device announces. Only time during which the device could fetch
    /// counts.
    pub(crate) join_window: Duration,
    pub(crate) interval: Duration,
    /// How long a client waits for every endpoint of its live subscriptions
    /// to serve its stored history before it counts the catch-up as run once
    /// any subscription has been served: a relay that never answers cannot
    /// hold every window open.
    pub(crate) catch_up_timeout: Duration,
    /// How long this client must have watched the device able to fetch
    /// before it announces or decides a repair reply: time for the worker to
    /// process what the catch-up placed.
    pub(crate) catch_up_settle: Duration,
    /// The repair reply slot: a leaf of rank `r` replies to an announce `r`
    /// slots after it decided to, so a reply sent by a higher rank can
    /// cancel its own.
    pub(crate) repair_slot: Duration,
    /// Randomized jitter range added to every repair reply's slot delay
    /// (including rank 0), capped to half a slot so rank cancellation holds.
    pub(crate) repair_jitter_min: Duration,
    pub(crate) repair_jitter_max: Duration,
    /// Randomized jitter range before an inviter sends its post-add push
    /// snapshot once the adding Commit merges.
    pub(crate) snapshot_jitter_min: Duration,
    pub(crate) snapshot_jitter_max: Duration,
    /// Bounded backoff delays for retrying a kind 447 announce when no peer
    /// repair reply arrives and peer push records are still missing (#4666).
    pub(crate) announce_retry_delays: [Duration; 3],
}

impl Default for PushAnnounceTiming {
    fn default() -> Self {
        Self {
            join_window: Duration::from_secs(60),
            interval: Duration::from_secs(7 * 24 * 60 * 60),
            catch_up_timeout: Duration::from_secs(3),
            catch_up_settle: Duration::from_secs(3),
            repair_slot: Duration::from_secs(15),
            repair_jitter_min: Duration::from_secs(2),
            repair_jitter_max: Duration::from_secs(7),
            snapshot_jitter_min: Duration::from_secs(2),
            snapshot_jitter_max: Duration::from_secs(20),
            announce_retry_delays: PUSH_ANNOUNCE_RETRY_DELAYS,
        }
    }
}

/// What a test sets for an account whose client the account worker owns, so
/// it cannot set the client's own fields: the push fetch clock's time,
/// whether the device can fetch, and whether the worker wakes its Push job
/// on its own turn, which a test of the watchdog turns off.
#[cfg(test)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct TestPushOverride {
    pub(crate) now_ms: i64,
    pub(crate) can_fetch: bool,
    pub(crate) turn_wake: bool,
}

/// Overrides by account data directory, so tests in one process that reuse
/// an account label never read each other's.
#[cfg(test)]
static TEST_PUSH_OVERRIDES: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, TestPushOverride>>,
> = std::sync::LazyLock::new(Default::default);

/// Holds a test's override for one account directory and removes it when
/// dropped, a failed test included.
#[cfg(test)]
pub(crate) struct TestPushOverrideGuard {
    dir: std::path::PathBuf,
}

#[cfg(test)]
impl TestPushOverrideGuard {
    pub(crate) fn set(dir: std::path::PathBuf, over: TestPushOverride) -> Self {
        TEST_PUSH_OVERRIDES
            .lock()
            .unwrap()
            .insert(dir.clone(), over);
        Self { dir }
    }

    pub(crate) fn update(&self, change: impl FnOnce(&mut TestPushOverride)) {
        if let Some(over) = TEST_PUSH_OVERRIDES.lock().unwrap().get_mut(&self.dir) {
            change(over);
        }
    }
}

#[cfg(test)]
impl Drop for TestPushOverrideGuard {
    fn drop(&mut self) {
        TEST_PUSH_OVERRIDES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.dir);
    }
}

/// Overrides only `push_now_ms()` by account directory without replacing the
/// per-group fetch clock with the account-wide test clock.
#[cfg(test)]
static TEST_PUSH_NOW_OVERRIDES: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, i64>>,
> = std::sync::LazyLock::new(Default::default);

/// Holds a test's `push_now_ms()` override for one account directory while
/// keeping the production per-group fetch clock active.
#[cfg(test)]
pub(crate) struct TestPushNowGuard {
    dir: std::path::PathBuf,
}

#[cfg(test)]
impl TestPushNowGuard {
    pub(crate) fn set(dir: std::path::PathBuf, now_ms: i64) -> Self {
        TEST_PUSH_NOW_OVERRIDES
            .lock()
            .unwrap()
            .insert(dir.clone(), now_ms);
        Self { dir }
    }

    pub(crate) fn set_now_ms(&self, now_ms: i64) {
        TEST_PUSH_NOW_OVERRIDES
            .lock()
            .unwrap()
            .insert(self.dir.clone(), now_ms);
    }
}

#[cfg(test)]
impl Drop for TestPushNowGuard {
    fn drop(&mut self) {
        TEST_PUSH_NOW_OVERRIDES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.dir);
    }
}

#[cfg(test)]
impl AppClient {
    fn test_push_override(&self) -> Option<TestPushOverride> {
        TEST_PUSH_OVERRIDES
            .lock()
            .unwrap()
            .get(&self.app.account_dir(&self.state.label))
            .copied()
    }

    /// Whether the worker wakes its Push job on its own turn; a test of the
    /// watchdog turns it off.
    pub(crate) fn test_push_turn_wake(&self) -> bool {
        self.test_push_override().is_none_or(|over| over.turn_wake)
    }
}

/// The most one look at the fetch clock counts. The worker looks every 15
/// seconds, so a longer gap is time the process did not run, such as a
/// suspended host.
const PUSH_FETCH_MAX_STEP_MS: i64 = 30_000;

/// One continuous fetch-capable stretch and how much of it this client has
/// watched without a suspend gap.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct FetchStretch {
    /// Whether the device could fetch at the last look: a stretch is under
    /// way.
    fetching: bool,
    /// How far the current stretch has been counted.
    counted_to_ms: i64,
    /// How much of the current stretch this client watched, in steps no
    /// longer than [`PUSH_FETCH_MAX_STEP_MS`]. Only this counts toward the
    /// catch-up settle.
    watched_ms: i64,
}

impl FetchStretch {
    fn new(opened_at_ms: i64) -> Self {
        Self {
            fetching: false,
            counted_to_ms: opened_at_ms,
            watched_ms: 0,
        }
    }

    fn advance(&mut self, can_fetch: bool, now_ms: i64) -> i64 {
        if !can_fetch {
            self.fetching = false;
            return 0;
        }
        let step = if self.fetching {
            now_ms.saturating_sub(self.counted_to_ms).max(0)
        } else {
            self.fetching = true;
            self.watched_ms = 0;
            0
        };
        self.counted_to_ms = now_ms;
        if step <= PUSH_FETCH_MAX_STEP_MS {
            self.watched_ms = self.watched_ms.saturating_add(step);
        } else {
            // The process did not run: what the catch-up placed must be
            // watched again before it counts as settled (mdk#2923).
            self.watched_ms = 0;
        }
        step.min(PUSH_FETCH_MAX_STEP_MS)
    }

    fn settled(&self, settle: Duration, now_ms: i64) -> bool {
        self.fetching
            && self.watched_ms >= millis(settle)
            && now_ms.saturating_sub(self.counted_to_ms) < PUSH_FETCH_MAX_STEP_MS
    }

    fn remaining_settle_ms(&self, settle: Duration, now_ms: i64) -> Option<u64> {
        if !self.fetching {
            return None;
        }
        let settle_ms = millis(settle);
        if self.watched_ms >= settle_ms {
            return None;
        }
        let elapsed_since_look = now_ms.saturating_sub(self.counted_to_ms).max(0);
        if elapsed_since_look >= PUSH_FETCH_MAX_STEP_MS {
            return None;
        }
        let remaining = settle_ms
            .saturating_sub(self.watched_ms)
            .saturating_sub(elapsed_since_look);
        (remaining > 0).then(|| u64::try_from(remaining).unwrap_or(u64::MAX))
    }

    fn remaining_sample_ms(&self, target_step_ms: i64, now_ms: i64) -> Option<u64> {
        if !self.fetching || target_step_ms <= 0 {
            return None;
        }
        let elapsed_since_look = now_ms.saturating_sub(self.counted_to_ms).max(0);
        if elapsed_since_look >= PUSH_FETCH_MAX_STEP_MS {
            return None;
        }
        let remaining = target_step_ms.saturating_sub(elapsed_since_look);
        (remaining > 0).then(|| u64::try_from(remaining).unwrap_or(u64::MAX))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct GroupFetchStretch {
    /// When this group first had `input.any == true` while another relay for
    /// the same group had not yet ended EOSE, for its per-group catch-up
    /// timeout.
    awaiting_since_ms: Option<i64>,
    stretch: FetchStretch,
}

impl GroupFetchStretch {
    fn remaining_timeout_ms(&self, timeout: Duration, now_ms: i64) -> Option<u64> {
        let awaiting_since = self.awaiting_since_ms?;
        let elapsed = now_ms.saturating_sub(awaiting_since).max(0);
        let remaining = millis(timeout).saturating_sub(elapsed);
        (remaining > 0).then(|| u64::try_from(remaining).unwrap_or(u64::MAX))
    }
}

/// What this client has seen of the time during which this device could fetch
/// its groups' messages. A client starts out unable to: it can only once its
/// own catch-up has run, so after a reconnect nothing counts, and nothing is
/// announced, until that reconnect's catch-up has.
///
/// In production, readiness is tracked per group from `AccountReplayCoverage`
/// so an unrelated unreachable relay cannot starve healthy groups across short
/// mobile sessions (#4666). Test overrides continue to drive `account`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PushFetchClock {
    /// Account-wide stretch used under test overrides and unit tests.
    account: FetchStretch,
    /// Per-group readiness stretches in production.
    groups: HashMap<GroupId, GroupFetchStretch>,
    /// Whether the most recent sample used the account-wide stretch.
    use_account_clock: bool,
    /// Whether at least one active group was waiting on relay catch-up EOSE on
    /// the last per-group sample (used to wake `Job::Push` when `replay_changes`
    /// arrives).
    awaiting_catch_up: bool,
}

impl PushFetchClock {
    pub(crate) fn new(opened_at_ms: i64) -> Self {
        Self {
            account: FetchStretch::new(opened_at_ms),
            groups: HashMap::new(),
            use_account_clock: false,
            awaiting_catch_up: false,
        }
    }

    /// Look at the account-wide clock at `now_ms`, when the device `can_fetch`
    /// or not. Returns the time to count toward the join windows: time since
    /// the last look, within one stretch, at most [`PUSH_FETCH_MAX_STEP_MS`].
    fn advance(&mut self, can_fetch: bool, now_ms: i64) -> i64 {
        self.use_account_clock = true;
        self.awaiting_catch_up = false;
        self.account.advance(can_fetch, now_ms)
    }

    /// Whether `group_id` has been watched able to fetch for at least `settle`
    /// in the current stretch, as of `now_ms`.
    pub(super) fn settled_for(&self, group_id: &GroupId, settle: Duration, now_ms: i64) -> bool {
        if self.use_account_clock {
            self.account.settled(settle, now_ms)
        } else {
            self.groups
                .get(group_id)
                .is_some_and(|group| group.stretch.settled(settle, now_ms))
        }
    }

    #[cfg(test)]
    fn settled(&self, settle: Duration, now_ms: i64) -> bool {
        self.account.settled(settle, now_ms)
    }

    fn remaining_settle_ms_for(
        &self,
        group_id: &GroupId,
        settle: Duration,
        now_ms: i64,
    ) -> Option<u64> {
        if self.use_account_clock {
            self.account.remaining_settle_ms(settle, now_ms)
        } else {
            self.groups
                .get(group_id)
                .and_then(|group| group.stretch.remaining_settle_ms(settle, now_ms))
        }
    }

    fn remaining_sample_ms_for(
        &self,
        group_id: &GroupId,
        target_step_ms: i64,
        now_ms: i64,
    ) -> Option<u64> {
        if self.use_account_clock {
            self.account.remaining_sample_ms(target_step_ms, now_ms)
        } else {
            self.groups
                .get(group_id)
                .and_then(|group| group.stretch.remaining_sample_ms(target_step_ms, now_ms))
        }
    }

    fn remaining_catch_up_timeout_ms_for(
        &self,
        group_id: &GroupId,
        timeout: Duration,
        now_ms: i64,
    ) -> Option<u64> {
        if self.use_account_clock {
            None
        } else {
            self.groups
                .get(group_id)
                .and_then(|group| group.remaining_timeout_ms(timeout, now_ms))
        }
    }

    pub(crate) fn awaiting_catch_up(&self) -> bool {
        !self.use_account_clock && self.awaiting_catch_up
    }

    pub(crate) fn forget_group(&mut self, group_id: &GroupId) {
        self.groups.remove(group_id);
    }
}

/// Where this device stands in its push join window in one group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PushJoinWindow {
    /// It has none: it created the group, joined before migration 0122, or
    /// announced once its window ended.
    Closed,
    /// It joined, and its join has not completed or T has not been counted
    /// since. It sends no `have` there and shares its record in a plain
    /// self-update.
    Open,
    /// T has been counted since its join completed, and it owes the announce
    /// that closes the window.
    Ended,
}

impl PushAnnounceTiming {
    fn effective_join_window_ms(&self, member_count: usize, random_draw: u64) -> i64 {
        let base_ms = millis(self.join_window);
        if self.join_window.is_zero() {
            return base_ms;
        }
        let small_max_ms = u64::try_from(base_ms)
            .unwrap_or(0)
            .min(PUSH_JOIN_WINDOW_SMALL_BASE_CAP_MS)
            / 4;
        let max_jitter_ms = if member_count > PUSH_JOIN_WINDOW_JITTER_THRESHOLD {
            (member_count as u64)
                .saturating_mul(PUSH_JOIN_WINDOW_JITTER_PER_MEMBER_MS)
                .max(small_max_ms)
                .min(PUSH_JOIN_WINDOW_JITTER_CAP_MS)
        } else {
            small_max_ms
        };
        if max_jitter_ms == 0 {
            return base_ms;
        }
        let min_jitter_ms = PUSH_JOIN_WINDOW_JITTER_MIN_MS.min(max_jitter_ms);
        let span = max_jitter_ms.saturating_sub(min_jitter_ms);
        let jitter_ms = min_jitter_ms.saturating_add(random_draw % span.saturating_add(1));
        base_ms.saturating_add(i64::try_from(jitter_ms).unwrap_or(i64::MAX))
    }

    /// Whether a group message sent now owes the group the periodic announce:
    /// the join window is over and the device has not announced there within
    /// the interval, or ever.
    fn periodic_due(
        &self,
        join_window: PushJoinWindow,
        state: Option<&AccountGroupPushGossipState>,
        now_ms: i64,
    ) -> bool {
        join_window != PushJoinWindow::Open
            && state
                .and_then(|state| state.last_announced_at_ms)
                .is_none_or(|announced| now_ms.saturating_sub(announced) >= millis(self.interval))
    }
}

/// An announce the runtime accepted into a group's outbox without publishing
/// it. A coexistence announce goes out as a v2 ask and a v1 announce, and
/// counts as published only once every part the outbox holds is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AcceptedPushAnnounce {
    /// The join window it was sent in.
    pub(crate) joining_since_ms: Option<i64>,
    /// The app events of its parts still in the outbox.
    pub(crate) app_event_ids: Vec<String>,
    /// The owed announce it was built under: once published, it settles that
    /// debt if nothing was owed since.
    pub(crate) settles_owed: Option<i64>,
    /// When this announce was built solely for a bounded unresponded-announce
    /// retry, the `(retry_count, expected_retry_after_ms)` it ran under.
    pub(crate) retry_from: Option<(u32, i64)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OwedPushAnnounce {
    closing_join_window: bool,
    settles_owed: Option<i64>,
    retry_from: Option<(u32, i64)>,
}

fn millis(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

impl AppClient {
    /// Read or lazily draw the randomized join-window jitter draw in memory
    /// without mutating SQLite. Persistence happens on the explicit write path
    /// in [`Self::advance_push_join_windows`].
    fn join_window_jitter_draw(
        &self,
        group_id: &GroupId,
        joining_since_ms: i64,
        persisted_draw: Option<u64>,
    ) -> u64 {
        let key = (group_id.clone(), joining_since_ms);
        let mut draws = self
            .push_join_window_jitter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(draw) = persisted_draw {
            draws.retain(|(group, _), _| group != group_id);
            draws.insert(key, draw);
            draw
        } else if let Some(&draw) = draws.get(&key) {
            draw
        } else {
            draws.retain(|(group, _), _| group != group_id);
            let draw =
                cgka_traits::EntropySource::sample_inclusive(&cgka_traits::OsEntropy, 0, u64::MAX);
            draws.insert(key, draw);
            draw
        }
    }

    /// Effective join window duration in ms for an open join window, reusing
    /// the persisted jitter draw so restarts keep a stable window end (#4666).
    /// Read-only with respect to SQLite.
    fn effective_push_join_window_ms(
        &self,
        group_id: &GroupId,
        state: &AccountGroupPushGossipState,
    ) -> Option<i64> {
        let joining_since_ms = state.joining_since_ms?;
        let member_count = self
            .runtime
            .group_record(group_id)
            .map(|group| group.members.len())
            .unwrap_or_else(|_| {
                self.stored_group(group_id)
                    .ok()
                    .flatten()
                    .map_or(0, |group| group.members.len())
            });
        let random_draw =
            self.join_window_jitter_draw(group_id, joining_since_ms, state.join_window_jitter_draw);
        Some(
            self.push_announce_timing
                .effective_join_window_ms(member_count, random_draw),
        )
    }

    /// Evaluate `group_id`'s push join window, reading the group's live member
    /// count only while a join window is actually open (`joining_since_ms` is
    /// set). Join-window announces — including `tokens: []` — carry `have` so
    /// ranked peers can repair missing push tokens for this joiner.
    fn push_join_window(
        &self,
        group_id: &GroupId,
        state: Option<&AccountGroupPushGossipState>,
    ) -> PushJoinWindow {
        let Some(state) = state else {
            return PushJoinWindow::Closed;
        };
        let Some(effective_ms) = self.effective_push_join_window_ms(group_id, state) else {
            return PushJoinWindow::Closed;
        };
        if state.joined_at_ms.is_some() && state.join_window_counted_ms >= effective_ms {
            PushJoinWindow::Ended
        } else {
            PushJoinWindow::Open
        }
    }

    /// Whether this device can share `target` in `group_id` now, as a plain
    /// self-update. A new or changed record after the join window, or with
    /// none opened, owes the group an announce, recorded here before anything
    /// is sent; `send_push_announce` sends it once it can, as the only path
    /// that builds announces. When what the decision needs cannot be read, or
    /// the debt cannot be recorded, the share waits, so its retry decides
    /// again.
    pub(super) fn push_share_ready(&self, group_id: &GroupId, target: PushShareTarget<'_>) -> bool {
        let group_id_hex = target.group_id_hex();
        let state = match self
            .app
            .group_push_gossip_state(&self.state.label, group_id_hex)
        {
            Ok(state) => state,
            Err(error) => {
                super::push_warning("push_share_ready", &error, "push join window read failed");
                return false;
            }
        };
        if self.push_join_window(group_id, state.as_ref()) == PushJoinWindow::Open {
            return true;
        }
        let is_new = match target {
            PushShareTarget::V1(record) => self.is_new_own_push_record(record),
            PushShareTarget::V2 {
                stored,
                server_key_id,
            } => self.is_new_own_push_record_v2(stored, server_key_id),
        };
        match is_new {
            Some(true) => self
                .record_push_announce_owed(group_id, self.push_now_ms())
                .is_ok(),
            Some(false) => true,
            None => false,
        }
    }

    /// Record that this device owes `group_id` an announce as of
    /// `owed_at_ms`. Returns the value stored, or `None` without a projected
    /// membership to record it for.
    fn record_push_announce_owed(
        &self,
        group_id: &GroupId,
        owed_at_ms: i64,
    ) -> Result<Option<i64>, AppError> {
        #[cfg(test)]
        if self.test_fail_push_announce_owed_write {
            return Err(AppError::BlockingTask(
                "injected owed push announce write failure".to_owned(),
            ));
        }
        self.app
            .record_group_push_announce_owed(
                &self.state.label,
                &hex::encode(group_id.as_slice()),
                owed_at_ms,
            )
            .inspect_err(|error| {
                super::push_warning(
                    "record_push_announce_owed",
                    error,
                    "owed push announce was not recorded",
                );
            })
    }

    /// Count the time since the last look during which each active group could
    /// fetch toward every join window whose join has completed, then record,
    /// for each open window, whether its join has now completed: the group
    /// state is stored and stable, and the post-join history fetch has ended.
    /// T counts from then.
    pub(crate) async fn advance_push_join_windows(&mut self) {
        if self.app.cursor_persistence() == crate::CursorPersistence::Frozen {
            return;
        }
        let now_ms = self.push_now_ms();
        let joining = match self.app.joining_group_push_gossip_states(&self.state.label) {
            Ok(joining) => joining,
            Err(error) => {
                super::push_warning(
                    "advance_push_join_windows",
                    &error,
                    "push join window read failed",
                );
                return;
            }
        };

        for state in &joining {
            if state.join_window_jitter_draw.is_none()
                && let Some(joining_since_ms) = state.joining_since_ms
                && let Ok(group_id) = hex::decode(&state.group_id_hex).map(GroupId::new)
            {
                let draw = self.join_window_jitter_draw(&group_id, joining_since_ms, None);
                if let Err(error) = self.app.record_group_push_join_window_jitter_draw(
                    &self.state.label,
                    &state.group_id_hex,
                    joining_since_ms,
                    draw,
                ) {
                    super::push_warning(
                        "advance_push_join_windows",
                        &error,
                        "push join window jitter draw was not persisted",
                    );
                }
            }
        }

        if let Some(can_fetch) = self.test_push_can_fetch_override() {
            let counted_ms = self.push_fetch_clock.advance(can_fetch, now_ms);
            if counted_ms > 0
                && let Err(error) = self
                    .app
                    .count_push_join_window_time(&self.state.label, counted_ms)
            {
                super::push_warning(
                    "advance_push_join_windows",
                    &error,
                    "push join window time was not counted",
                );
            }
        } else {
            self.advance_per_group_push_fetch_clocks(&joining, now_ms)
                .await;
        }

        for state in joining {
            if state.joined_at_ms.is_some() {
                continue;
            }
            let Ok(group_id) = hex::decode(&state.group_id_hex).map(GroupId::new) else {
                continue;
            };
            let Some(completed_at_ms) = self.push_join_completed_at(&group_id) else {
                continue;
            };
            if let Err(error) = self.app.record_group_push_gossip_join(
                &self.state.label,
                &state.group_id_hex,
                completed_at_ms,
            ) {
                super::push_warning(
                    "advance_push_join_windows",
                    &error,
                    "push join completion was not recorded",
                );
            }
        }
    }

    /// Groups whose per-group fetch clock should be sampled now: open join
    /// windows, owed announces, due bounded announce retries, and pending
    /// repair asks. Shared by [`Self::advance_per_group_push_fetch_clocks`]
    /// and [`Self::push_fetch_clock_has_unsampled_group`].
    fn push_fetch_clock_sampled_groups(
        &self,
        joining: &[AccountGroupPushGossipState],
        now_ms: i64,
    ) -> Result<HashSet<GroupId>, AppError> {
        let mut active_groups = HashSet::new();
        for state in joining {
            if let Ok(group_id) = hex::decode(&state.group_id_hex).map(GroupId::new) {
                active_groups.insert(group_id);
            }
        }
        for state in self
            .app
            .owed_group_push_announce_states(&self.state.label)?
        {
            if let Ok(group_id) = hex::decode(&state.group_id_hex).map(GroupId::new) {
                active_groups.insert(group_id);
            }
        }
        for state in self
            .app
            .due_group_push_announce_retry_states(&self.state.label, now_ms)?
        {
            if let Ok(group_id) = hex::decode(&state.group_id_hex).map(GroupId::new) {
                active_groups.insert(group_id);
            }
        }
        for group_id in self.push_repairs.group_ids() {
            active_groups.insert(group_id);
        }
        Ok(active_groups)
    }

    /// Whether some group with active push timing work has not yet been
    /// sampled into `push_fetch_clock.groups`. Checking entry existence (never
    /// `fetching`) ensures a newly arrived group wakes `Job::Push` at most
    /// once even when its relays are unreachable.
    pub(crate) fn push_fetch_clock_has_unsampled_group(&self) -> bool {
        if self.app.cursor_persistence() == crate::CursorPersistence::Frozen
            || self.push_fetch_clock.use_account_clock
            || self.test_push_can_fetch_override().is_some()
        {
            return false;
        }
        let Ok(joining) = self.app.joining_group_push_gossip_states(&self.state.label) else {
            return false;
        };
        let now_ms = self.push_now_ms();
        let Ok(active_groups) = self.push_fetch_clock_sampled_groups(&joining, now_ms) else {
            return false;
        };
        active_groups
            .iter()
            .any(|group_id| !self.push_fetch_clock.groups.contains_key(group_id))
    }

    async fn advance_per_group_push_fetch_clocks(
        &mut self,
        joining: &[AccountGroupPushGossipState],
        now_ms: i64,
    ) {
        let mut join_completed_hex = HashMap::new();
        for state in joining {
            if state.joined_at_ms.is_some()
                && let Ok(group_id) = hex::decode(&state.group_id_hex).map(GroupId::new)
            {
                join_completed_hex.insert(group_id, state.group_id_hex.as_str());
            }
        }
        let active_groups = match self.push_fetch_clock_sampled_groups(joining, now_ms) {
            Ok(active_groups) => active_groups,
            Err(error) => {
                super::push_warning(
                    "advance_push_join_windows",
                    &error,
                    "push timing group scan failed",
                );
                return;
            }
        };

        self.push_fetch_clock.use_account_clock = false;
        self.push_fetch_clock.awaiting_catch_up = false;
        self.push_fetch_clock
            .groups
            .retain(|group_id, _| active_groups.contains(group_id));
        if active_groups.is_empty() {
            return;
        }

        let health = self.relay_plane.relay_health().await;
        let connected = !health.sdk_backed || health.connected > 0;
        let group_inputs = self.adapter.account_group_subscription_inputs().await;
        let timeout_ms = millis(self.push_announce_timing.catch_up_timeout);

        let mut join_window_updates: Vec<(&str, i64)> = Vec::new();
        for group_id in &active_groups {
            let input = group_inputs.get(group_id).copied().unwrap_or_default();
            let entry = self
                .push_fetch_clock
                .groups
                .entry(group_id.clone())
                .or_default();
            let can_fetch = if !connected {
                entry.awaiting_since_ms = None;
                self.push_fetch_clock.awaiting_catch_up = true;
                false
            } else if input.complete || (input.settled && input.any) {
                entry.awaiting_since_ms = None;
                true
            } else if input.any {
                let awaiting_since = *entry.awaiting_since_ms.get_or_insert(now_ms);
                let timed_out = now_ms.saturating_sub(awaiting_since) >= timeout_ms;
                if !timed_out {
                    self.push_fetch_clock.awaiting_catch_up = true;
                }
                timed_out
            } else {
                entry.awaiting_since_ms = None;
                self.push_fetch_clock.awaiting_catch_up = true;
                false
            };

            let counted_ms = entry.stretch.advance(can_fetch, now_ms);
            if counted_ms > 0
                && let Some(&group_id_hex) = join_completed_hex.get(group_id)
            {
                join_window_updates.push((group_id_hex, counted_ms));
            }
        }

        if !join_window_updates.is_empty()
            && let Err(error) = self
                .app
                .count_push_join_window_time_for_groups(&self.state.label, &join_window_updates)
        {
            super::push_warning(
                "advance_push_join_windows",
                &error,
                "push join window time was not counted",
            );
        }
    }

    fn test_push_can_fetch_override(&self) -> Option<bool> {
        #[cfg(test)]
        {
            self.test_push_device_can_fetch
                .or_else(|| self.test_push_override().map(|over| over.can_fetch))
        }
        #[cfg(not(test))]
        {
            None
        }
    }

    /// Whether the fetch clock has at least one active group still waiting on
    /// relay EOSE catch-up, so `replay_changes` wakes `Job::Push` right away.
    pub(crate) fn push_fetch_clock_awaiting_catch_up(&self) -> bool {
        self.push_fetch_clock.awaiting_catch_up()
    }

    /// Earliest strictly future wait for the push fetch clock: per-group
    /// `catch_up_timeout`, `catch_up_settle`, or short mobile join-window
    /// sampling (5 s). Returns `None` once work is settled or held (`NotYet`)
    /// so `Job::Push` never busy-loops.
    pub(crate) fn next_push_fetch_clock_wait(&self) -> Option<Duration> {
        if self.app.cursor_persistence() == crate::CursorPersistence::Frozen {
            return None;
        }
        let now_ms = self.push_now_ms();
        let settle = self.push_announce_timing.catch_up_settle;
        let timeout = self.push_announce_timing.catch_up_timeout;
        let mut earliest_ms: Option<u64> = None;
        let mut consider = |wait_ms: Option<u64>| {
            if let Some(ms) = wait_ms.filter(|ms| *ms > 0) {
                earliest_ms = Some(earliest_ms.map_or(ms, |cur| cur.min(ms)));
            }
        };

        if let Ok(joining) = self.app.joining_group_push_gossip_states(&self.state.label) {
            for state in joining {
                let Ok(group_id) = hex::decode(&state.group_id_hex).map(GroupId::new) else {
                    continue;
                };
                if state.joined_at_ms.is_none() {
                    continue;
                }
                let Some(effective_ms) = self.effective_push_join_window_ms(&group_id, &state)
                else {
                    continue;
                };
                if state.join_window_counted_ms < effective_ms {
                    let remaining_window_ms =
                        effective_ms.saturating_sub(state.join_window_counted_ms);
                    let target_step_ms = remaining_window_ms.min(PUSH_JOIN_WINDOW_SAMPLE_MS);
                    consider(self.push_fetch_clock.remaining_sample_ms_for(
                        &group_id,
                        target_step_ms,
                        now_ms,
                    ));
                    consider(
                        self.push_fetch_clock
                            .remaining_catch_up_timeout_ms_for(&group_id, timeout, now_ms),
                    );
                } else if !self.announce_left_in_outbox(&group_id, Some(&state))
                    && matches!(
                        self.push_gossip_gate(&state.group_id_hex, None),
                        PushGossipGate::Due
                    )
                {
                    consider(
                        self.push_fetch_clock
                            .remaining_settle_ms_for(&group_id, settle, now_ms),
                    );
                    consider(
                        self.push_fetch_clock
                            .remaining_catch_up_timeout_ms_for(&group_id, timeout, now_ms),
                    );
                }
            }
        }

        if let Ok(owed) = self.app.owed_group_push_announce_states(&self.state.label) {
            for state in owed {
                let Ok(group_id) = hex::decode(&state.group_id_hex).map(GroupId::new) else {
                    continue;
                };
                if self.push_join_window(&group_id, Some(&state)) != PushJoinWindow::Open
                    && !self.announce_left_in_outbox(&group_id, Some(&state))
                    && matches!(
                        self.push_gossip_gate(&state.group_id_hex, None),
                        PushGossipGate::Due
                    )
                {
                    consider(
                        self.push_fetch_clock
                            .remaining_settle_ms_for(&group_id, settle, now_ms),
                    );
                    consider(
                        self.push_fetch_clock
                            .remaining_catch_up_timeout_ms_for(&group_id, timeout, now_ms),
                    );
                }
            }
        }

        if let Ok(due_retries) = self
            .app
            .due_group_push_announce_retry_states(&self.state.label, now_ms)
        {
            for state in due_retries {
                let Ok(group_id) = hex::decode(&state.group_id_hex).map(GroupId::new) else {
                    continue;
                };
                if self.push_join_window(&group_id, Some(&state)) != PushJoinWindow::Open
                    && !self.announce_left_in_outbox(&group_id, Some(&state))
                    && matches!(
                        self.push_gossip_gate(&state.group_id_hex, None),
                        PushGossipGate::Due
                    )
                {
                    consider(
                        self.push_fetch_clock
                            .remaining_settle_ms_for(&group_id, settle, now_ms),
                    );
                    consider(
                        self.push_fetch_clock
                            .remaining_catch_up_timeout_ms_for(&group_id, timeout, now_ms),
                    );
                }
            }
        }

        for group_id in self.push_repairs.groups_awaiting_settle(now_ms) {
            let group_id_hex = hex::encode(group_id.as_slice());
            if matches!(
                self.push_gossip_gate(&group_id_hex, None),
                PushGossipGate::Due
            ) {
                consider(
                    self.push_fetch_clock
                        .remaining_settle_ms_for(&group_id, settle, now_ms),
                );
                consider(
                    self.push_fetch_clock
                        .remaining_catch_up_timeout_ms_for(&group_id, timeout, now_ms),
                );
            }
        }

        earliest_ms.map(Duration::from_millis)
    }

    /// The time the push fetch clock reads: the wall clock, or a test's.
    pub(crate) fn push_now_ms(&self) -> i64 {
        #[cfg(test)]
        if let Some(now_ms) = self
            .test_push_now_ms
            .or_else(|| self.test_push_override().map(|over| over.now_ms))
            .or_else(|| {
                let dir = self.app.account_dir(&self.state.label);
                TEST_PUSH_NOW_OVERRIDES.lock().unwrap().get(&dir).copied()
            })
        {
            return now_ms;
        }
        notifications::unix_now_ms()
    }

    /// When this device's join to `group_id` completed, or `None` while it
    /// has not: the group must be stable and its post-join history fetch
    /// ended, as fetched or at its deadline. The announce at the end of the
    /// window finds what an expired fetch missed. A copy with no fetch
    /// recorded completes once stable.
    fn push_join_completed_at(&self, group_id: &GroupId) -> Option<i64> {
        if !matches!(
            self.runtime.epoch_state(group_id),
            Some(cgka_traits::EpochState::Stable { .. })
        ) {
            return None;
        }
        match self.runtime.post_join_history_fetch(group_id) {
            Ok(Some(fetch)) => fetch
                .completion
                .map(|completion| i64::try_from(completion.completed_at_ms).unwrap_or(i64::MAX)),
            Ok(None) => Some(notifications::unix_now_ms()),
            Err(error) => {
                tracing::warn!(
                    target: "marmot_app::notifications",
                    method = "push_join_completed_at",
                    error_kind = AppError::from(error).privacy_safe_kind(),
                    "post-join history fetch read failed",
                );
                None
            }
        }
    }

    /// This device sent a group message in `group_id`, published or accepted
    /// into the group's outbox: owe the group the periodic announce if it is
    /// due, for the account worker to send right after. An announce sent
    /// while the message waits in the outbox waits behind it. An announce
    /// already waiting in the outbox stands for it: once published it
    /// restarts the interval, and if the outbox drops it, the debt it was
    /// sent for is still owed.
    pub(crate) fn note_push_announce_after_send(&mut self, group_id: &GroupId) {
        let group_id_hex = hex::encode(group_id.as_slice());
        let state = match self
            .app
            .group_push_gossip_state(&self.state.label, &group_id_hex)
        {
            Ok(state) => state,
            Err(error) => {
                super::push_warning(
                    "note_push_announce_after_send",
                    &error,
                    "push announce state read failed",
                );
                return;
            }
        };
        let now_ms = self.push_now_ms();
        let join_window = self.push_join_window(group_id, state.as_ref());
        if self
            .push_announce_timing
            .periodic_due(join_window, state.as_ref(), now_ms)
            && !self.announce_left_in_outbox(group_id, state.as_ref())
            && matches!(
                self.record_push_announce_owed(group_id, now_ms),
                Ok(Some(_))
            )
        {
            self.push_registration_share_queued = true;
        }
    }

    /// Cancel any pending unresponded-announce retry for `group_id` (for
    /// instance when a peer's kind 448/449 repair reply arrives).
    pub(super) fn clear_push_announce_retry_best_effort(&self, group_id: &GroupId) {
        if let Err(error) = self
            .app
            .clear_group_push_announce_retry(&self.state.label, &hex::encode(group_id.as_slice()))
        {
            super::push_warning(
                "clear_push_announce_retry_best_effort",
                &error,
                "push announce retry was not cleared",
            );
        }
    }

    /// Whether this device still lacks any peer push token or tombstone in a
    /// multi-member group and therefore needs bounded post-join repair retries
    /// when its join-window announce goes unanswered.
    ///
    /// Returning `false` once at least one peer push record or tombstone is
    /// stored avoids steady-state retry loops in groups that include desktop,
    /// CLI, or notification-disabled peers that never register a push token.
    /// Partial coverage (knowing some push-enabled peers but not others yet)
    /// intentionally does not schedule post-join retries; missing peers catch
    /// up via normal gossip, own-token updates, or periodic announces.
    fn needs_post_join_push_repair_retry(&self, group_id: &GroupId) -> bool {
        let Ok(ctx) = self.runtime.group_push_v2_context(group_id) else {
            return false;
        };
        let peer_leaves = ctx
            .leaves
            .iter()
            .filter(|leaf| leaf.leaf_index != ctx.own_leaf_index)
            .collect::<Vec<_>>();
        if peer_leaves.is_empty() {
            return false;
        }
        let group_id_hex = hex::encode(group_id.as_slice());
        let policy = self.push_group_policy(&ctx);
        let canonical = super::canonical_push_binding_set(&ctx);

        if let Ok(tokens_v2) = self
            .app
            .active_group_push_tokens_v2(&self.state.label, &group_id_hex)
            && tokens_v2.iter().any(|stored| {
                stored.record.leaf_index != ctx.own_leaf_index
                    && super::push_v2_token_matches_canonical(stored, &canonical)
            })
        {
            return false;
        }
        if let Ok(tombstones_v2) = self
            .app
            .active_group_push_token_tombstones_v2(&self.state.label, &group_id_hex)
            && tombstones_v2.iter().any(|tombstone| {
                tombstone.removal.leaf_index != ctx.own_leaf_index
                    && super::push_v2_tombstone_matches_canonical(tombstone, &canonical)
            })
        {
            return false;
        }
        if policy == super::PushGroupPolicy::Coexistence {
            let active_v1 = peer_leaves
                .iter()
                .map(|leaf| (hex::encode(leaf.member.as_slice()), leaf.leaf_index))
                .collect::<HashSet<_>>();
            if let Ok(tokens_v1) = self
                .app
                .stored_group_push_tokens(&self.state.label, &group_id_hex)
                && tokens_v1.iter().any(|stored| {
                    stored.record_digest.is_some()
                        && active_v1.contains(&(
                            stored.record.member_id_hex.clone(),
                            stored.record.leaf_index,
                        ))
                })
            {
                return false;
            }
            if let Ok(tombstones_v1) = self
                .app
                .group_push_token_tombstones(&self.state.label, &group_id_hex)
                && tombstones_v1.iter().any(|tombstone| {
                    tombstone.removal.as_ref().is_some_and(|removal| {
                        active_v1.contains(&(removal.member_id_hex.clone(), removal.leaf_index))
                    })
                })
            {
                return false;
            }
        }

        true
    }

    /// Groups that are owed an announce now, by group id: those whose join
    /// window has ended, those with another announce owed outside an open
    /// window, and those whose bounded unresponded-announce retry came due. A
    /// group whose announce this client left in the outbox in its current
    /// window is skipped. None is owed until that group has been able to fetch
    /// for the settle time, so an announce names what this client's catch-up
    /// brought.
    fn owed_push_announces(&self) -> Result<BTreeMap<String, OwedPushAnnounce>, AppError> {
        let mut owed = BTreeMap::new();
        if self.app.cursor_persistence() == crate::CursorPersistence::Frozen {
            return Ok(owed);
        }
        let now_ms = self.push_now_ms();
        let settle = self.push_announce_timing.catch_up_settle;
        for state in self
            .app
            .joining_group_push_gossip_states(&self.state.label)?
        {
            let Ok(group_id) = hex::decode(&state.group_id_hex).map(GroupId::new) else {
                continue;
            };
            if self.push_fetch_clock.settled_for(&group_id, settle, now_ms)
                && self.push_join_window(&group_id, Some(&state)) == PushJoinWindow::Ended
                && !self.announce_left_in_outbox(&group_id, Some(&state))
            {
                owed.insert(
                    state.group_id_hex,
                    OwedPushAnnounce {
                        closing_join_window: true,
                        settles_owed: state.announce_owed_at_ms,
                        retry_from: None,
                    },
                );
            }
        }
        for state in self
            .app
            .owed_group_push_announce_states(&self.state.label)?
        {
            let Ok(group_id) = hex::decode(&state.group_id_hex).map(GroupId::new) else {
                continue;
            };
            if self.push_fetch_clock.settled_for(&group_id, settle, now_ms)
                && self.push_join_window(&group_id, Some(&state)) != PushJoinWindow::Open
                && !self.announce_left_in_outbox(&group_id, Some(&state))
            {
                owed.entry(state.group_id_hex).or_insert(OwedPushAnnounce {
                    closing_join_window: state.joining_since_ms.is_some(),
                    settles_owed: state.announce_owed_at_ms,
                    retry_from: None,
                });
            }
        }
        for state in self
            .app
            .due_group_push_announce_retry_states(&self.state.label, now_ms)?
        {
            let Some(retry_after_ms) = state.announce_retry_after_ms else {
                continue;
            };
            let Ok(group_id) = hex::decode(&state.group_id_hex).map(GroupId::new) else {
                continue;
            };
            if self.push_fetch_clock.settled_for(&group_id, settle, now_ms)
                && self.push_join_window(&group_id, Some(&state)) != PushJoinWindow::Open
                && !self.announce_left_in_outbox(&group_id, Some(&state))
            {
                owed.entry(state.group_id_hex).or_insert(OwedPushAnnounce {
                    closing_join_window: false,
                    settles_owed: state.announce_owed_at_ms,
                    retry_from: Some((state.announce_retry_count, retry_after_ms)),
                });
            }
        }
        Ok(owed)
    }

    /// Whether this client left an announce in `group_id`'s outbox in the
    /// join window `state` records. A Welcome since then opened a new window,
    /// which owes its own announce.
    fn announce_left_in_outbox(
        &self,
        group_id: &GroupId,
        state: Option<&AccountGroupPushGossipState>,
    ) -> bool {
        self.accepted_push_announces
            .get(group_id)
            .is_some_and(|accepted| {
                accepted.joining_since_ms == state.and_then(|state| state.joining_since_ms)
            })
    }

    /// The runtime accepted the announce whose parts are `app_event_ids` in
    /// `group_id`, built under the owed announce `settles_owed`, into the
    /// outbox without publishing them: send no other there in this join
    /// window until the outbox publishes them all or drops one.
    fn note_push_announce_left_in_outbox(
        &mut self,
        group_id: &GroupId,
        app_event_ids: Vec<String>,
        settles_owed: Option<i64>,
        retry_from: Option<(u32, i64)>,
    ) {
        let joining_since_ms = match self
            .app
            .group_push_gossip_state(&self.state.label, &hex::encode(group_id.as_slice()))
        {
            Ok(state) => state.and_then(|state| state.joining_since_ms),
            Err(error) => {
                super::push_warning(
                    "note_push_announce_left_in_outbox",
                    &error,
                    "push join window read failed",
                );
                None
            }
        };
        self.accepted_push_announces.insert(
            group_id.clone(),
            AcceptedPushAnnounce {
                joining_since_ms,
                app_event_ids,
                settles_owed,
                retry_from,
            },
        );
    }

    /// Settle the announces this client left in an outbox that `effects`
    /// report published or dropped. One whose parts have all published counts
    /// as an announce published at once, unless a Welcome has opened a new
    /// join window since, which owes its own. A dropped part lifts the hold,
    /// and the announce it was sent for, still owed, is sent again.
    pub(crate) fn settle_accepted_push_announces(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
    ) {
        if self.accepted_push_announces.is_empty() {
            return;
        }
        let published = effects
            .published_app_messages
            .iter()
            .map(|published| (&published.group_id, &published.app_event_id, true));
        let dropped = effects
            .failed_app_messages
            .iter()
            .map(|failed| (&failed.group_id, &failed.app_event_id, false));
        for (group_id, app_event_id, was_published) in published.chain(dropped) {
            let Some(accepted) = self.accepted_push_announces.get_mut(group_id) else {
                continue;
            };
            let Some(part) = accepted
                .app_event_ids
                .iter()
                .position(|id| id == app_event_id)
            else {
                continue;
            };
            if !was_published {
                self.accepted_push_announces.remove(group_id);
                self.push_registration_share_queued = true;
                continue;
            }
            accepted.app_event_ids.swap_remove(part);
            if !accepted.app_event_ids.is_empty() {
                continue;
            }
            let Some(accepted) = self.accepted_push_announces.remove(group_id) else {
                continue;
            };
            match self
                .app
                .group_push_gossip_state(&self.state.label, &hex::encode(group_id.as_slice()))
            {
                Ok(state)
                    if state.as_ref().and_then(|state| state.joining_since_ms)
                        == accepted.joining_since_ms =>
                {
                    self.record_push_announce(
                        group_id,
                        accepted.joining_since_ms.is_some(),
                        accepted.settles_owed,
                        accepted.retry_from,
                    );
                }
                Ok(_) => {}
                Err(error) => {
                    super::push_warning(
                        "settle_accepted_push_announces",
                        &error,
                        "push join window read failed",
                    );
                    self.push_registration_share_queued = true;
                }
            }
        }
    }

    /// Whether an announce this device owes can be sent now.
    pub(crate) fn has_due_push_announce(&self) -> bool {
        if self.app.cursor_persistence() == crate::CursorPersistence::Frozen {
            return false;
        }
        match self.owed_push_announces() {
            Ok(owed) => owed.iter().any(|(group_id_hex, entry)| {
                match self.push_gossip_gate(group_id_hex, None) {
                    PushGossipGate::Due => true,
                    PushGossipGate::Void => entry.retry_from.is_some(),
                    PushGossipGate::NotYet => false,
                }
            }),
            Err(error) => {
                super::push_warning(
                    "has_due_push_announce",
                    &error,
                    "owed push announce read failed",
                );
                true
            }
        }
    }

    /// Send every announce this device owes in a group that can take it now.
    /// Returns whether one that could be sent remains owed.
    ///
    /// Only a published announce counts: it closes the join window and
    /// restarts the interval. One the runtime only accepted into the group's
    /// outbox stays owed, and this client sends no other there in that join
    /// window, not even for a changed record, so an offline device does not
    /// fill its outbox with announces.
    pub(crate) async fn send_due_push_announces(&mut self) -> bool {
        if self.app.cursor_persistence() == crate::CursorPersistence::Frozen {
            return false;
        }
        self.advance_push_join_windows().await;
        let owed = match self.owed_push_announces() {
            Ok(owed) => owed,
            Err(error) => {
                super::push_warning(
                    "send_due_push_announces",
                    &error,
                    "owed push announce read failed",
                );
                return true;
            }
        };
        let mut pending = false;
        for (group_id_hex, entry) in owed {
            let Ok(group_id) = hex::decode(&group_id_hex).map(GroupId::new) else {
                continue;
            };
            match self.push_gossip_gate(&group_id_hex, None) {
                PushGossipGate::NotYet => continue,
                PushGossipGate::Void => {
                    if entry.retry_from.is_some() {
                        self.clear_push_announce_retry_best_effort(&group_id);
                    }
                    continue;
                }
                PushGossipGate::Due => {}
            }
            if entry.retry_from.is_some() && !self.needs_post_join_push_repair_retry(&group_id) {
                self.clear_push_announce_retry_best_effort(&group_id);
                continue;
            }
            match self.send_push_announce(&group_id).await {
                Ok(left_in_outbox) if left_in_outbox.is_empty() => {
                    pending |= !self.record_push_announce(
                        &group_id,
                        entry.closing_join_window,
                        entry.settles_owed,
                        entry.retry_from,
                    );
                }
                Ok(left_in_outbox) => {
                    self.note_push_announce_left_in_outbox(
                        &group_id,
                        left_in_outbox,
                        entry.settles_owed,
                        entry.retry_from,
                    );
                }
                // The group's state changed since it was checked; the next
                // check sends the announce or finds the group gone.
                Err(
                    AppError::GroupRemoved(_)
                    | AppError::GroupDisbanding(_)
                    | AppError::UserBlocked,
                ) => {
                    if entry.retry_from.is_some() {
                        self.clear_push_announce_retry_best_effort(&group_id);
                    }
                }
                Err(error) => {
                    super::push_warning(
                        "send_due_push_announces",
                        &error,
                        "push announce remains owed",
                    );
                    pending = true;
                }
            }
        }
        pending
    }

    /// Record that an announce in `group_id` was published, closing its join
    /// window and scheduling a bounded retry only for post-join announces when
    /// no peer push record or tombstone is stored yet. It settles the owed
    /// announce it was built under, `settles_owed`, unless another was owed
    /// since. Returns false when the write failed.
    pub(super) fn record_push_announce(
        &mut self,
        group_id: &GroupId,
        closing_join_window: bool,
        settles_owed: Option<i64>,
        retry_from: Option<(u32, i64)>,
    ) -> bool {
        self.accepted_push_announces.remove(group_id);
        self.push_join_window_jitter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(group, _), _| group != group_id);
        let now_ms = self.push_now_ms();
        let eligible_for_retry = closing_join_window || retry_from.is_some();
        let next_retry_count = match retry_from {
            Some((count, _)) => count.saturating_add(1),
            None => 0,
        };
        let next_retry_after_ms = eligible_for_retry
            .then(|| {
                self.push_announce_timing
                    .announce_retry_delays
                    .get(next_retry_count as usize)
            })
            .flatten()
            .filter(|delay| !delay.is_zero() && self.needs_post_join_push_repair_retry(group_id))
            .map(|delay| {
                let base_ms = u64::try_from(millis(*delay)).unwrap_or(0);
                let jitter_span = base_ms / 4;
                let jitter_ms = if jitter_span == 0 {
                    0
                } else {
                    cgka_traits::EntropySource::sample_inclusive(
                        &cgka_traits::OsEntropy,
                        0,
                        jitter_span,
                    )
                };
                now_ms.saturating_add(
                    i64::try_from(base_ms.saturating_add(jitter_ms)).unwrap_or(i64::MAX),
                )
            });
        let retry_plan = PushAnnounceRetryPlan {
            retry_count: next_retry_count,
            retry_after_ms: next_retry_after_ms,
            expected_retry_after_ms: retry_from.map(|(_, due)| due),
        };
        match self.app.record_group_push_gossip_announce_with_retry(
            &self.state.label,
            &hex::encode(group_id.as_slice()),
            now_ms,
            settles_owed,
            retry_plan,
        ) {
            Ok(_) => true,
            Err(error) => {
                super::push_warning(
                    "record_push_announce",
                    &error,
                    "published push announce was not recorded",
                );
                false
            }
        }
    }

    /// Send an announce carrying this device's own stored records in
    /// `group_id`, or `tokens: []` when it has none. This is the only path that
    /// builds announces: a registration share sends records only. In a
    /// coexistence group the announce has a v2 part and a v1 part, each asking
    /// the peers that hold only that version. Returns the app event ids of the
    /// parts the runtime left in the outbox, empty when all published.
    async fn send_push_announce(&mut self, group_id: &GroupId) -> Result<Vec<String>, AppError> {
        let group_id_hex = hex::encode(group_id.as_slice());
        let ctx = self.runtime.group_push_v2_context(group_id)?;
        let policy = self.push_group_policy(&ctx);
        let account = self.app.account_home().account(&self.state.label)?;
        let member_id_hex = account.account_id_hex;
        let canonical = super::canonical_push_binding_set(&ctx);

        let held_v2 = self
            .app
            .active_group_push_tokens_v2(&self.state.label, &group_id_hex)?
            .into_iter()
            .filter(|stored| super::push_v2_token_matches_canonical(stored, &canonical))
            .collect::<Vec<_>>();
        let tombstones_v2 = self
            .app
            .active_group_push_token_tombstones_v2(&self.state.label, &group_id_hex)?
            .into_iter()
            .filter(|tombstone| super::push_v2_tombstone_matches_canonical(tombstone, &canonical))
            .collect::<Vec<_>>();
        // Ask in v2 whenever an upgraded peer could hold v2 records, even with no
        // local server KEM or held records: peers may have retired their v1
        // records, so a v1-only ask from an empty device would never reach them.
        let group_has_v2_peer = super::group_has_push_v2_peer(&ctx);
        let send_v2 = policy == super::PushGroupPolicy::V2Only
            || group_has_v2_peer
            || !held_v2.is_empty()
            || !tombstones_v2.is_empty();

        // Coexistence keeps a v1 part too: an upgraded peer whose server lacks
        // `0x647a` still publishes only a v1 record.
        let send_v1 = policy == super::PushGroupPolicy::Coexistence;

        let mut left_in_outbox = Vec::new();

        if send_v2 {
            let own_binding = super::PushV2LeafBinding::own(&member_id_hex, &ctx);
            let own_v2 = held_v2
                .iter()
                .filter(|stored| {
                    own_binding
                        .as_ref()
                        .is_some_and(|own| own.holds_token(stored))
                })
                .cloned()
                .collect::<Vec<_>>();
            let content = self.build_push_announce_v2(
                group_id,
                ctx.ciphersuite_id,
                &own_v2,
                &held_v2,
                &tombstones_v2,
            )?;
            if let Some(event_id) = self
                .send_push_update(group_id, notifications::PushGossipVersion::V2, content)
                .await?
            {
                left_in_outbox.push(event_id);
            }
        }

        if send_v1 && let Some(event_id) = self.send_push_announce_v1_part(group_id, &ctx).await? {
            left_in_outbox.push(event_id);
        }

        Ok(left_in_outbox)
    }

    /// The `marmot-push-v1` part of an announce in a coexistence group: this
    /// device's own v1 records and a `have` of every v1 record and tombstone
    /// it holds. Returns its app event id when the runtime left it in the
    /// outbox. Goes away with `marmot-push-v1`.
    async fn send_push_announce_v1_part(
        &mut self,
        group_id: &GroupId,
        ctx: &marmot_session::GroupPushV2Context,
    ) -> Result<Option<String>, AppError> {
        let group_id_hex = hex::encode(group_id.as_slice());
        let member_id_hex = self
            .app
            .account_home()
            .account(&self.state.label)?
            .account_id_hex;
        let held = self
            .app
            .stored_group_push_tokens(&self.state.label, &group_id_hex)?;
        let tombstones = self
            .app
            .group_push_token_tombstones(&self.state.label, &group_id_hex)?;
        let own = held
            .iter()
            .filter(|stored| {
                stored.record_digest.is_some()
                    && stored.record.member_id_hex == member_id_hex
                    && stored.record.leaf_index == ctx.own_leaf_index
            })
            .map(|stored| stored.record.clone())
            .collect::<Vec<_>>();
        let content = self.build_push_announce_with(group_id, &own, &held, &tombstones)?;
        self.send_push_update(group_id, notifications::PushGossipVersion::V1, content)
            .await
    }

    fn is_new_own_push_record_v2(
        &self,
        stored_target: &notifications::StoredGroupPushTokenV2,
        server_key_id: [u8; 8],
    ) -> Option<bool> {
        let target = &stored_target.record;
        let binding = super::PushV2LeafBinding::of_token(stored_target);
        let server_key_id_hex = hex::encode(server_key_id);
        match self
            .app
            .active_group_push_tokens_v2(&self.state.label, &target.group_id_hex)
        {
            Ok(stored) => Some(!stored.iter().any(|existing| {
                binding.holds_share(
                    existing,
                    target.platform,
                    &target.server_pubkey_hex,
                    &target.token_fingerprint,
                    &target.relay_hint,
                    &server_key_id_hex,
                )
            })),
            Err(error) => {
                super::push_warning(
                    "is_new_own_push_record_v2",
                    &error,
                    "stored push v2 token read failed",
                );
                None
            }
        }
    }

    /// Whether sharing `record` shares a new or changed record of this
    /// device's: none is stored for its record key, or the stored one names
    /// another token or relay hint. Re-sharing the stored registration, as
    /// after a member add, shares neither. `None` when the read failed.
    fn is_new_own_push_record(&self, record: &notifications::GroupPushTokenRecord) -> Option<bool> {
        match self
            .app
            .group_push_tokens(&self.state.label, &record.group_id_hex)
        {
            Ok(stored) => Some(!stored.iter().any(|stored| {
                stored.member_id_hex == record.member_id_hex
                    && stored.leaf_index == record.leaf_index
                    && stored.platform == record.platform
                    && stored.server_pubkey_hex == record.server_pubkey_hex
                    && stored.token_fingerprint == record.token_fingerprint
                    && stored.relay_hint == record.relay_hint
            })),
            Err(error) => {
                super::push_warning(
                    "is_new_own_push_record",
                    &error,
                    "stored push token read failed",
                );
                None
            }
        }
    }

    /// The content of a `marmot-push-v1` announce in `group_id` carrying
    /// `own`, this device's current records there, and naming every record
    /// and tombstone in `held` and `tombstones` that fits.
    fn build_push_announce_with(
        &self,
        group_id: &GroupId,
        own: &[notifications::GroupPushTokenRecord],
        held: &[notifications::StoredGroupPushToken],
        tombstones: &[notifications::StoredPushTokenTombstone],
    ) -> Result<String, AppError> {
        let sender_hex = self
            .app
            .account_home()
            .account(&self.state.label)?
            .account_id_hex;
        let announce = notifications::push_announce(
            own,
            held,
            tombstones,
            &sender_hex,
            group_id.as_slice().len(),
        )?;
        tracing::debug!(
            target: "marmot_app::notifications",
            method = "build_push_announce",
            own_records = own.len(),
            listed = announce.listed,
            unlisted = announce.unlisted,
            unknown_digests = announce.unknown_digests,
            "push announce prepared",
        );
        Ok(announce.content)
    }

    pub(super) fn build_push_announce_v2(
        &self,
        group_id: &GroupId,
        ciphersuite: u16,
        own: &[notifications::StoredGroupPushTokenV2],
        held: &[notifications::StoredGroupPushTokenV2],
        tombstones: &[notifications::StoredPushTokenTombstoneV2],
    ) -> Result<String, AppError> {
        let sender_hex = self
            .app
            .account_home()
            .account(&self.state.label)?
            .account_id_hex;
        let announce = notifications::push_announce_v2(
            own,
            held,
            tombstones,
            &sender_hex,
            ciphersuite,
            group_id.as_slice().len(),
        )?;
        tracing::debug!(
            target: "marmot_app::notifications",
            method = "build_push_announce_v2",
            own_records = own.len(),
            listed = announce.listed,
            unlisted = announce.unlisted,
            unknown_digests = announce.unknown_digests,
            "push v2 announce prepared",
        );
        Ok(announce.content)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Time counts only within a stretch during which the device can fetch,
    /// from the look after the one that began it, a look at a time at most
    /// one step. The settle counts only steps this client watched, so a
    /// suspended process counts nothing toward it.
    #[test]
    fn the_fetch_clock_counts_only_while_the_device_can_fetch() {
        let settle = Duration::from_secs(10);
        let mut clock = PushFetchClock::new(0);
        assert_eq!(clock.advance(false, 1_000), 0);
        assert!(!clock.settled(Duration::ZERO, 1_000));
        assert_eq!(clock.advance(true, 2_000), 0, "a stretch begins");
        assert!(clock.settled(Duration::ZERO, 2_000));
        assert_eq!(clock.advance(true, 7_000), 5_000);
        assert_eq!(clock.advance(true, 7_000), 0);
        assert!(!clock.settled(settle, 7_000));
        assert_eq!(clock.advance(true, 12_000), 5_000);
        assert!(clock.settled(settle, 12_000));
        assert_eq!(clock.advance(false, 13_000), 0, "the stretch ends");
        assert!(!clock.settled(Duration::ZERO, 13_000));
        assert_eq!(
            clock.advance(true, 100_000),
            0,
            "offline time is not counted"
        );
        assert_eq!(
            clock.advance(true, 100_000 + 3_600_000),
            PUSH_FETCH_MAX_STEP_MS,
            "a suspended process counts one step"
        );
        assert!(
            !clock.settled(settle, 100_000 + 3_600_000),
            "and nothing toward the settle"
        );
        assert_eq!(clock.advance(true, 3_706_000), 6_000);
        assert!(!clock.settled(settle, 3_706_000));
        assert_eq!(clock.advance(true, 3_710_000), 4_000);
        assert!(clock.settled(settle, 3_710_000));
        assert!(clock.settled(settle, 3_710_000 + PUSH_FETCH_MAX_STEP_MS - 1));
        assert!(
            !clock.settled(settle, 3_710_000 + PUSH_FETCH_MAX_STEP_MS),
            "a last look a full step old says nothing about now"
        );
        assert_eq!(
            clock.advance(true, 3_710_000 + 3_600_000),
            PUSH_FETCH_MAX_STEP_MS
        );
        assert!(
            !clock.settled(settle, 3_710_000 + 3_600_000),
            "a look after a suspend starts the watch again"
        );
    }
}
