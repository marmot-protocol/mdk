//! Groups that hold events of the same gap compare in one request (mdk#5119).

use marmot_forensics::{RecoveryRunnerFetch, RecoveryRunnerFetchEnd, RecoveryRunnerOutcome};

use super::comparison::{ids, spread};
use super::*;
use crate::history_notices::ledger_route_tag;

/// The group routes 1 to `count` on [`RELAY`], which compares. Each owes
/// `[floor, t0 - 1]`, holds some of its events there and misses others.
struct Chats {
    account: Account,
    clock: Clock,
    routes: Vec<Route>,
    held: Vec<Event>,
    missing: Vec<Event>,
    t0: u64,
    floor: u64,
}

impl Chats {
    fn new(count: u8) -> Self {
        Self::missing(count, |_| 2)
    }

    fn missing(count: u8, misses: impl Fn(u8) -> u64) -> Self {
        Self::owing_last(HOUR, count, misses)
    }

    fn owing_last(seconds: u64, count: u8, misses: impl Fn(u8) -> u64) -> Self {
        let (account, clock, t0) = timed_account();
        let floor = t0 - seconds;
        let (mut held, mut missing) = (Vec::new(), Vec::new());
        for byte in 1..=count {
            let has = spread([byte; 32], floor, t0, 3);
            account.hold(&group(byte), &has);
            held.extend(has);
            missing.extend(spread(
                [byte; 32],
                (floor + 5).min(t0 - 1),
                t0,
                misses(byte),
            ));
        }
        let chats = Self {
            account,
            clock,
            routes: (1..=count).map(group).collect(),
            held,
            missing,
            t0,
            floor,
        };
        for route in &chats.routes {
            chats.account.rechecked(route, RELAY, t0);
        }
        chats
    }

    fn relay(&self) -> ModelRelay {
        self.relay_with(caps(500, true))
    }

    fn relay_with(&self, caps: RelayCaps) -> ModelRelay {
        ModelRelay::new(RELAY, caps)
            .with_events(self.held.iter().chain(&self.missing).cloned().collect())
            .with_group_batching()
            .checking(&self.account)
    }

    fn host(&self, relay: &Arc<ModelRelay>) -> Arc<TestHost> {
        let routes: Vec<&Route> = self.routes.iter().collect();
        self.account
            .live_route_host(&self.clock, &routes, relay, self.floor, self.t0)
    }

    fn debt(&self, route: &Route) -> Vec<RecoveryCoverageRange> {
        self.account.debt(route, RELAY, self.t0 - 1)
    }

    fn owing(&self) -> usize {
        self.routes
            .iter()
            .filter(|route| !self.debt(route).is_empty())
            .count()
    }

    /// Every chat is up to date: no debt, and what it missed was admitted.
    fn assert_done(&self) {
        assert_eq!(self.owing(), 0);
        let admitted: BTreeSet<_> = self
            .account
            .admitted()
            .into_iter()
            .map(|(_, id)| id)
            .collect();
        let missing: BTreeSet<_> = self
            .missing
            .iter()
            .map(|event| event.id.to_bytes().to_vec())
            .collect();
        assert_eq!(admitted, missing);
    }

    fn assert_nobody_struck(&self) {
        for route in &self.routes {
            let unit = self.account.unit(route, RELAY);
            assert_eq!(
                (unit.no_progress, unit.backoff_step),
                (0, 0),
                "{route:?} was struck"
            );
        }
    }
}

/// How many groups each comparison named.
fn sizes(relay: &ModelRelay) -> Vec<usize> {
    relay.compared_groups().iter().map(Vec::len).collect()
}

fn named(relay: &ModelRelay) -> Vec<Vec<u8>> {
    relay
        .compared_groups()
        .iter()
        .map(|groups| {
            let mut bytes: Vec<u8> = groups.iter().map(|id| id[0]).collect();
            bytes.sort_unstable();
            bytes
        })
        .collect()
}

fn route_obligation(route: &Route) -> String {
    hex::encode(ledger_route_tag(route))
}

fn assert_route_bytes(account: &Account, route: &Route, now: u64, expected: u64) {
    let paused_at = |max_bytes: u64| {
        let mut unit = test_policy().unit;
        unit.max_route_attempts_per_hour = u64::MAX;
        unit.max_route_event_bytes_per_hour = max_bytes;
        account
            .schedule(route, &unit, now)
            .paused_until_seconds
            .is_some()
    };
    if expected > 0 {
        assert!(
            paused_at(expected),
            "route charged fewer than {expected} bytes"
        );
    }
    assert!(
        !paused_at(expected + 1),
        "route charged more than {expected} bytes"
    );
}

/// The requests do not grow with the number of chats.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sixteen_holding_chats_share_one_comparison() {
    for count in [1, 4, 16] {
        let chats = Chats::new(count);
        let relay = chats.relay().build();
        let host = chats.host(&relay);
        let (mut runner, _handle) = runner(&host, test_policy());

        assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
        assert_eq!(sizes(&relay), [usize::from(count)]);
        assert_eq!(relay.fetched_groups().len(), 1);
        assert_eq!(relay.requests(), 2);
        assert_eq!(
            relay.fetched_ids().into_iter().collect::<BTreeSet<_>>(),
            ids(&chats.missing)
        );
        // A re-check planned before it is planned again (mdk#5208).
        assert_eq!(runner.signals.staged_events.load(Ordering::Acquire), 1);
        assert_eq!(
            chats.account.usage(chats.clock.now()).attempts,
            u64::from(count)
        );
        idle(runner.step().await);
        chats.assert_done();
        assert!(relay.refetches().is_empty());
    }
}

/// Chats that hold nothing join the comparison: an empty set is right for them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_chat_that_holds_nothing_joins_the_comparison() {
    let mut chats = Chats::new(3);
    let empty = group(4);
    let events = spread([4; 32], chats.floor, chats.t0, 5);
    chats.routes.push(empty.clone());
    chats.missing.extend(events);
    chats.account.rechecked(&empty, RELAY, chats.t0);
    let relay = chats.relay().build();
    let host = chats.host(&relay);
    let (mut runner, _handle) = runner(&host, test_policy());

    // Three quanta at most: the empty chat may be picked first, and sweeps then.
    run_until_idle(&mut runner, 3).await;
    chats.assert_done();
    assert_eq!(relay.comparisons().len(), 1);
}

/// Chats reconnect within seconds of each other. One window takes them all,
/// and an event the live subscription already covers is left to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tails_some_seconds_apart_still_make_one_window() {
    let chats = Chats::new(4);
    let live = event([4; 32], chats.t0 - 2);
    let mut relay = chats.relay();
    relay.events.push(live.clone());
    let relay = relay.build();
    let host = chats.host(&relay);
    for (index, route) in chats.routes.iter().enumerate() {
        host.tails.stand(route, RELAY, chats.t0 - index as u64);
    }
    let (mut runner, _handle) = runner(&host, test_policy());

    ran(runner.step().await);
    assert_eq!(sizes(&relay), [4]);
    idle(runner.step().await);
    for (index, route) in chats.routes.iter().enumerate() {
        let until = chats.t0 - index as u64 - 1;
        assert!(chats.account.debt(route, RELAY, until).is_empty());
    }
    assert!(
        chats
            .account
            .admitted()
            .iter()
            .all(|(_, id)| *id != live.id.to_bytes().to_vec())
    );
}

/// An old gap and the recent one with covered time between them are one
/// window. What the relay turns out to have in the covered time is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn covered_time_between_two_gaps_is_compared_with_them() {
    let mut chats = Chats::missing(3, |_| 0);
    let (from, to) = (chats.floor + 10 * 60, chats.t0 - 10 * 60);
    for (index, route) in chats.routes.iter().enumerate() {
        let byte = (index + 1) as u8;
        chats.account.live_boundary(route, RELAY, from, to);
        // Uncovered debt before and after the covered middle range.
        chats.missing.push(event([byte; 32], chats.floor + 60));
        chats.missing.push(event([byte; 32], chats.t0 - 60));
    }
    // Single late event inside the already-covered middle range for chat 2 only.
    chats.missing.push(event([2; 32], from + 60));
    let relay = chats.relay().build();
    let host = chats.host(&relay);
    let before_process_late = recovery_runner_counts().late_findings;
    let (mut runner, handle) = runner(&host, test_policy());

    ran(runner.step().await);
    assert_eq!(sizes(&relay), [3]);
    assert_eq!(handle.late_findings(), 1);
    assert!(
        recovery_runner_counts().late_findings > before_process_late,
        "process late_findings counter must include combined-comparison late findings"
    );
    let audits: BTreeMap<_, _> = host
        .take_audited()
        .into_iter()
        .filter_map(|(_, kind)| match kind {
            AuditEventKind::RecoveryRunnerFetched {
                obligation_id,
                fetch,
                outcome,
                end,
                late_findings,
                ..
            } => Some((obligation_id, (fetch, outcome, end, late_findings))),
            _ => None,
        })
        .collect();
    assert_eq!(audits.len(), 3);
    for (index, route) in chats.routes.iter().enumerate() {
        let expected_late = u64::from(index == 1);
        assert_eq!(
            audits[&route_obligation(route)],
            (
                RecoveryRunnerFetch::Compare,
                RecoveryRunnerOutcome::Advanced,
                RecoveryRunnerFetchEnd::Finished,
                expected_late,
            )
        );
    }
    idle(runner.step().await);
    chats.assert_done();
}

/// A chat that owes only the last hour does not wait for all of another chat's
/// long backlog on a slow relay, though it has that time covered itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_long_backlog_does_not_hold_up_a_chat_that_owes_little() {
    let mut chats = Chats::new(2);
    let oldest = chats.floor - 10 * DAY;
    let backlog = spread([2; 32], oldest, chats.floor, 120);
    chats.missing.extend(backlog);
    let relay = chats.relay().carrying(12).build();
    let host = chats.host(&relay);
    for route in &chats.routes {
        chats.account.goal(route, oldest);
    }
    let little = &chats.routes[0];
    chats
        .account
        .live_boundary(little, RELAY, oldest, chats.floor - 1);
    let (mut runner, _handle) = runner(&host, test_policy());

    let mut quanta = 0;
    while !chats.debt(little).is_empty() {
        ran(runner.step().await);
        quanta += 1;
    }
    assert_eq!(sizes(&relay)[0], 2, "they started together");
    assert!(quanta <= 5, "it waited {quanta} quanta");
    assert!(!chats.debt(&chats.routes[1]).is_empty());
}

/// Only the chat that owes little leaves the batch then. The others still share
/// their comparisons.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chats_with_a_long_backlog_stay_together() {
    let mut chats = Chats::new(5);
    let oldest = chats.floor - 10 * DAY;
    for byte in 2..=5 {
        chats
            .missing
            .extend(spread([byte; 32], oldest, chats.floor, 30));
    }
    let relay = chats.relay().carrying(12).build();
    let host = chats.host(&relay);
    for route in &chats.routes {
        chats.account.goal(route, oldest);
    }
    let little = &chats.routes[0];
    chats
        .account
        .live_boundary(little, RELAY, oldest, chats.floor - 1);
    let (mut runner, _handle) = runner(&host, test_policy());

    let mut quanta = 0;
    while !chats.debt(little).is_empty() {
        ran(runner.step().await);
        quanta += 1;
    }
    assert!(quanta <= 6, "it waited {quanta} quanta");
    for _ in 0..3 {
        ran(runner.step().await);
    }
    let mut asked = named(&relay);
    asked.dedup();
    assert_eq!(asked, [vec![1, 2, 3, 4, 5], vec![1], vec![2, 3, 4, 5]]);
}

/// A chat that joined lately is not asked about history from before it: that
/// is not its own, and another chat's gap is no reason to download it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recent_joiner_is_not_asked_about_older_gaps() {
    let chats = Chats::new(3);
    let joined = chats.t0 - 40 * 60;
    let joiner = &chats.routes[2];
    let relay = chats.relay().build();
    let host = chats.account.route_host(
        &chats.clock,
        &chats.routes.iter().collect::<Vec<_>>(),
        &relay,
    );
    for route in &chats.routes[..2] {
        chats.account.goal(route, chats.floor);
        // They owe the first ten minutes alone, so they come before the joiner.
        chats
            .account
            .live_boundary(route, RELAY, chats.floor + 600, chats.t0 - 1);
    }
    chats.account.goal(joiner, joined);
    for route in &chats.routes {
        host.tails.stand(route, RELAY, chats.t0);
    }
    let (mut runner, _handle) = runner(&host, test_policy());

    ran(runner.step().await);
    assert_eq!(named(&relay), [vec![1, 2], vec![3]]);
    assert_eq!(relay.comparisons()[1].since, joined);
    idle(runner.step().await);
    assert_eq!(chats.owing(), 0);
    let before: BTreeSet<_> = chats
        .missing
        .iter()
        .filter(|event| {
            group_tag(event) == Some(vec![3; 32]) && event.created_at.as_secs() < joined
        })
        .map(|event| event.id)
        .collect();
    assert!(!before.is_empty());
    assert!(relay.fetched_ids().iter().all(|id| !before.contains(id)));
}

/// A relay that will not compare several groups at once strikes nobody: the
/// chats compare one at a time, and are tried together again later.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_combined_comparison_strikes_nobody() {
    let faults: [fn() -> CompareReply; 3] = [
        || CompareReply::Closed(ClosedReason::from_message("invalid: too many tags")),
        || CompareReply::Unsupported,
        // How a relay's NOTICE that names no comparison looks.
        || CompareReply::Unreachable(UnreachableKind::TimedOut),
    ];
    for fault in faults {
        let chats = Chats::new(3);
        let relay = chats.relay().failing_combined_comparisons(fault).build();
        let host = chats.host(&relay);
        let (mut runner, _handle) = runner(&host, test_policy());

        assert_eq!(ran(runner.step().await).outcome, Outcome::Unanswered);
        assert_eq!(chats.account.usage(chats.clock.now()).attempts, 0);
        chats.assert_nobody_struck();
        assert!(
            chats
                .account
                .app
                .recovery_relay_health(RELAY)
                .unwrap()
                .is_none_or(|health| health.unreachable_streak == 0)
        );
        assert_eq!(
            run_until_idle(&mut runner, 4).await,
            [Outcome::Advanced; 3],
            "each compares alone"
        );
        assert_eq!(sizes(&relay), [3, 1, 1, 1]);
        assert!(relay.queries().is_empty());
        chats.assert_done();

        chats
            .clock
            .advance(select::BATCH_SATURATION_COOLDOWN_SECS + 1);
        for route in &chats.routes {
            chats.account.loss(route, chats.floor);
        }
        ran(runner.step().await);
        assert_eq!(sizes(&relay).last(), Some(&3), "tried again");
    }
}

/// A relay that keeps rate-limiting a combined comparison cools down, as it
/// does for one chat, and one chat takes the verdict.
#[tokio::test(start_paused = true)]
async fn a_rate_limited_combined_comparison_cools_the_relay_down() {
    let chats = Chats::new(3);
    let relay = chats
        .relay()
        .failing_combined_comparisons(|| {
            CompareReply::Closed(ClosedReason::from_message("rate-limited: slow down"))
        })
        .build();
    let host = chats.host(&relay);
    let mut policy = test_policy();
    policy.sweep.rate_limit_backoff = Duration::from_millis(50);
    policy.compare_quantum = Duration::from_millis(300);
    let (mut runner, _handle) = runner(&host, policy);

    assert_eq!(ran(runner.step().await).outcome, Outcome::RateLimited);
    let asked = sizes(&relay).len();
    assert!(asked > 1, "it waited and asked again");
    assert_eq!(chats.account.usage(chats.clock.now()).attempts, 1);
    idle(runner.step().await);
    assert_eq!(sizes(&relay).len(), asked, "the relay is left alone");
}

/// A successful first window followed by a `rate-limited:` second window near
/// the quantum deadline settles the first window's progress and carries the
/// remaining relay wait across settlement so the next quantum does not
/// immediately re-contact the rate-limited relay.
#[tokio::test(start_paused = true)]
async fn a_later_rate_limit_near_the_deadline_carries_its_wait_across_settlement() {
    let make_policy = || {
        let mut policy = test_policy();
        policy.compare_quantum = Duration::from_secs(2);
        policy.sweep.min_request_interval = Duration::from_millis(1_500);
        policy.sweep.rate_limit_backoff = Duration::from_secs(3);
        policy
    };
    let setup = || {
        let chats = Chats::new(3);
        let joined = chats.t0 - 40 * 60;
        let relay = chats.relay().rate_limiting_requests(2..3).build();
        let host = chats.account.route_host(
            &chats.clock,
            &chats.routes.iter().collect::<Vec<_>>(),
            &relay,
        );
        for route in &chats.routes[..2] {
            chats.account.goal(route, chats.floor);
            chats
                .account
                .live_boundary(route, RELAY, chats.floor + 600, chats.t0 - 1);
        }
        chats.account.goal(&chats.routes[2], joined);
        for route in &chats.routes {
            host.tails.stand(route, RELAY, chats.t0);
        }
        (chats, joined, relay, host)
    };

    // Step-by-step check: Window 1 certifies at 1.5 s, Window 2 hits
    // `rate-limited:` at 1.5 s (wait 3 s >= 2 s deadline), earlier progress
    // settles, and no next request runs before `t_rl + backoff`.
    {
        let (chats, joined, relay, host) = setup();
        let policy = make_policy();
        let (mut runner, _handle) = runner(&host, policy);

        let started = tokio::time::Instant::now();
        assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
        assert!(
            started.elapsed() <= policy.compare_quantum,
            "quantum time cap remains intact"
        );
        assert_eq!(named(&relay), [vec![1, 2], vec![3]]);
        assert_eq!(relay.requests(), 3);
        assert!(chats.debt(&chats.routes[0]).is_empty());
        assert!(chats.debt(&chats.routes[1]).is_empty());
        assert_eq!(chats.debt(&chats.routes[2]), [range(joined, chats.t0 - 1)]);

        // Remaining wait is the full 3 s backoff from `t_rl` (1.5 s).
        assert!(idle(runner.step().await).is_some());
        assert_eq!(relay.requests(), 3);

        tokio::time::advance(Duration::from_millis(2_999)).await;
        assert!(idle(runner.step().await).is_some());
        assert_eq!(relay.requests(), 3);

        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
        let times = relay.request_times();
        assert!(times.len() >= 4);
        assert_eq!(times[1] - times[0], Duration::from_millis(1_500));
        assert_eq!(times[3] - times[2], policy.sweep.rate_limit_backoff);
        assert_eq!(chats.owing(), 0);
    }

    // Background runner loop check: the spawned runner sleeps out the exact
    // remaining wait and issues the next request at `t_rl + backoff`.
    {
        let (chats, _joined, relay, host) = setup();
        let policy = make_policy();
        let (runner, handle) = runner(&host, policy);
        let task = runner.spawn();

        wait_until("catch-up after rate limit", Duration::from_secs(10), || {
            chats.owing() == 0
        })
        .await;
        handle.shutdown();
        task.await.unwrap();

        let times = relay.request_times();
        assert!(times.len() >= 4);
        assert_eq!(times[1] - times[0], Duration::from_millis(1_500));
        assert_eq!(times[3] - times[2], policy.sweep.rate_limit_backoff);
    }
}

/// An explicit pass serves each unit once. A refused combined comparison did
/// not serve its first chat, so the pass still asks it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pass_asks_every_chat_after_a_refused_batch() {
    let chats = Chats::new(3);
    let relay = chats
        .relay()
        .failing_combined_comparisons(|| CompareReply::Unsupported)
        .build();
    let host = chats.host(&relay);
    let (mut runner, _handle) = runner(&host, test_policy());

    runner.run_pass(Duration::from_secs(30)).await;
    assert_eq!(chats.owing(), 0);
}

/// A relay whose connection ends on a combined comparison still brings every
/// chat up to date, and one chat takes the verdict each time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_combined_comparison_is_one_chats_verdict() {
    let chats = Chats::new(3);
    let relay = chats
        .relay()
        .failing_combined_comparisons(|| CompareReply::Unreachable(UnreachableKind::Disconnected))
        .build();
    let host = chats.host(&relay);
    let (mut runner, _handle) = runner(&host, test_policy());

    assert_eq!(ran(runner.step().await).outcome, Outcome::Unreachable);
    assert_eq!(chats.account.health(RELAY).unreachable_streak, 1);
    assert_eq!(chats.account.usage(chats.clock.now()).attempts, 1);
    // A relay that just failed is asked about one chat at a time.
    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    assert_eq!(sizes(&relay), [3, 1]);
    assert_eq!(chats.account.health(RELAY).unreachable_streak, 0);
    for _ in 0..4 {
        run_until_idle(&mut runner, 6).await;
        chats.clock.advance_to(chats.clock.now() + 60);
    }
    chats.assert_done();
}

/// A relay that never answers reaches its cooldown one request later than
/// without combined comparisons.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_relay_still_cools_down() {
    let chats = Chats::new(4);
    let relay = chats.relay().unreachable().build();
    let host = chats.host(&relay);
    record_caps(&chats.account.app, RELAY, caps(500, true), chats.t0);
    let policy = test_policy();
    let (mut runner, _handle) = runner(&host, policy);

    for _ in 0..=policy.unit.cooldown_after_unreachable {
        ran(runner.step().await);
    }
    assert!(chats.account.health(RELAY).cooldown.is_some());
    assert_eq!(sizes(&relay), [4, 1, 1, 1]);
}

/// A relay that does not say how much it returns could cut the shared set
/// unseen, so it compares one chat at a time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_without_a_published_limit_compares_one_chat_at_a_time() {
    let chats = Chats::new(3);
    let relay = chats
        .relay_with(RelayCaps {
            max_limit: None,
            negentropy: true,
        })
        .build();
    let host = chats.host(&relay);
    let (mut runner, _handle) = runner(&host, test_policy());

    run_until_idle(&mut runner, 4).await;
    assert_eq!(sizes(&relay), [1, 1, 1]);
    chats.assert_done();
}

/// A relay that cuts a comparison's set at its limit and says nothing hides the
/// oldest events. No comparison, combined or not, takes such a set as whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_set_cut_at_the_relays_limit_proves_nothing() {
    for count in [1, 3] {
        let chats = Chats::missing(count, |_| 40);
        let relay = chats.relay_with(caps(20, true)).cutting_sets().build();
        let host = chats.host(&relay);
        let (mut runner, _handle) = runner(&host, test_policy());

        run_until_idle(&mut runner, 40).await;
        chats.assert_done();
    }
}

/// One chat that misses very much leaves the batch. The others finish without
/// it, and nobody is struck.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_very_busy_chat_leaves_the_batch() {
    let chats = Chats::missing(4, |byte| if byte == 2 { 400 } else { 2 });
    let relay = chats.relay().build();
    let host = chats.host(&relay);
    let mut policy = test_policy();
    policy.staging.group_events = 80;
    let (mut runner, _handle) = runner(&host, policy);

    ran(runner.step().await);
    assert_eq!(sizes(&relay)[0], 4);
    let first = relay.compared_groups().len();
    run_until_idle(&mut runner, 40).await;
    let later = &named(&relay)[first..];
    assert!(
        later
            .iter()
            .all(|groups| *groups == [2] || !groups.contains(&2)),
        "{later:?}"
    );
    assert!(later.contains(&vec![1, 3, 4]), "{later:?}");
    chats.assert_nobody_struck();
    chats.assert_done();
}

/// An id a relay lists and does not return leaves the whole window unproven.
/// Which chat's it is shows only once each compares alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_withheld_event_strikes_only_its_own_chat() {
    let chats = Chats::new(3);
    let withheld = chats
        .missing
        .iter()
        .find(|event| group_tag(event) == Some(vec![2; 32]))
        .unwrap();
    let relay = chats.relay().withholding_event(withheld).build();
    let host = chats.host(&relay);
    let (mut runner, _handle) = runner(&host, test_policy());

    assert_eq!(ran(runner.step().await).outcome, Outcome::Unanswered);
    assert_eq!(chats.owing(), 3, "nothing is covered");
    chats.assert_nobody_struck();
    let fetched = relay.fetched_ids().len();
    for _ in 0..3 {
        ran(runner.step().await);
    }
    assert_eq!(sizes(&relay)[1..], [1, 1, 1]);
    assert_eq!(chats.owing(), 1);
    assert_eq!(chats.account.unit(&chats.routes[1], RELAY).no_progress, 1);
    for index in [0, 2] {
        assert_eq!(
            chats.account.unit(&chats.routes[index], RELAY).no_progress,
            0
        );
    }
    assert_eq!(
        relay.fetched_ids()[fetched..],
        [withheld.id],
        "what came the first time is kept"
    );
}

/// A loss in one chat while the relay answers takes back that chat's coverage
/// alone. In an explicit pass, taking back the whole proved range still
/// settles `Unanswered` with its attempt refunded while debiting the events
/// and bytes already read toward the pass's allowance (for both a peer and the
/// first chat).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_loss_during_the_exchange_keeps_its_own_chats_debt() {
    let chats = Chats::new(3);
    let relay = chats.relay().build();
    relay.gate.hold_from(1);
    let host = chats.host(&relay);
    let (mut runner, _handle) = runner(&host, test_policy());

    let stepping = tokio::spawn(async move {
        ran(runner.step().await);
        runner
    });
    wait_until("the fetch", WAIT, || relay.gate.waiting() == 1).await;
    let since = chats.t0 - 60;
    chats.account.loss(&chats.routes[1], since);
    relay.gate.open();
    let mut runner = stepping.await.unwrap();
    for (index, route) in chats.routes.iter().enumerate() {
        let owed = chats.debt(route);
        if index == 1 {
            assert_eq!(owed, [range(since, chats.t0 - 1)]);
        } else {
            assert!(owed.is_empty());
        }
    }
    run_until_idle(&mut runner, 3).await;
    chats.assert_done();

    // Explicit-pass case: a loss at `floor` during the fetch takes back the
    // whole proved range (`report.end == SweepEnd::Finished`,
    // `outcome == Unanswered`). Both the first-chat fallback (`target = 0`)
    // and a peer (`target = 1`) must keep the `Unanswered` attempt refund and
    // debit already-read events and bytes against the pass's allowance so
    // retry defers until the next pass.
    for target in [0usize, 1] {
        for by_bytes in [false, true] {
            let chats = Chats::missing(3, |byte| {
                if usize::from(byte - 1) == target {
                    4
                } else {
                    0
                }
            });
            let target_bytes: u64 = chats
                .missing
                .iter()
                .map(|event| event.as_json().len() as u64)
                .sum();
            assert_eq!(chats.missing.len(), 4);
            assert!(target_bytes > 0);
            let relay = chats.relay().build();
            relay.gate.hold_from(1);
            let host = chats.host(&relay);
            let mut policy = test_policy();
            if by_bytes {
                policy.staging.group_events = 2_048;
                policy.staging.group_bytes = target_bytes;
            } else {
                policy.staging.group_events = 4;
            }
            let (mut runner, _handle) = super::runner(&host, policy);

            let passing = tokio::spawn(async move {
                runner.run_pass(Duration::from_secs(30)).await;
                runner
            });
            wait_until("the fetch", WAIT, || relay.gate.waiting() == 1).await;
            chats.account.loss(&chats.routes[target], chats.floor);
            relay.gate.open();
            let mut runner = passing.await.unwrap();

            assert_eq!(
                named(&relay),
                [[1, 2, 3]],
                "target={target} by_bytes={by_bytes}: taken-back read must be debited so retry defers in this pass"
            );
            assert_eq!(
                chats.account.usage(chats.clock.now()).attempts,
                2,
                "target={target} by_bytes={by_bytes}: taken-back Unanswered attempt must be refunded"
            );
            chats.assert_nobody_struck();

            let outcomes: BTreeMap<_, _> = host
                .take_audited()
                .into_iter()
                .filter_map(|(_, kind)| match kind {
                    AuditEventKind::RecoveryRunnerFetched {
                        obligation_id,
                        outcome,
                        ..
                    } => Some((obligation_id, outcome)),
                    _ => None,
                })
                .collect();
            for (index, route) in chats.routes.iter().enumerate() {
                if index == target {
                    assert_eq!(chats.debt(route), [range(chats.floor, chats.t0 - 1)]);
                    assert_eq!(
                        outcomes.get(&route_obligation(route)),
                        Some(&RecoveryRunnerOutcome::Unanswered),
                        "target={target} by_bytes={by_bytes}: taken-back chat must settle Unanswered"
                    );
                } else {
                    assert!(chats.debt(route).is_empty());
                    assert_eq!(
                        outcomes.get(&route_obligation(route)),
                        Some(&RecoveryRunnerOutcome::Advanced),
                        "target={target} by_bytes={by_bytes}: unaffected peer must settle Advanced"
                    );
                }
            }

            // A fresh explicit pass completes the deferred chat with one
            // additional attempt and no refetched events.
            runner.run_pass(Duration::from_secs(30)).await;
            assert_eq!(named(&relay), vec![vec![1, 2, 3], vec![(target + 1) as u8]]);
            assert_eq!(chats.account.usage(chats.clock.now()).attempts, 3);
            assert_eq!(relay.fetched_ids().len(), 4);
            chats.assert_nobody_struck();
            chats.assert_done();
        }
    }
}

/// A chat whose events route nowhere yet keeps its debt; the others stage.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_chat_that_cannot_be_staged_holds_back_no_other() {
    let chats = Chats::new(3);
    let relay = chats.relay().build();
    let host = chats.host(&relay);
    let lagging = chats
        .missing
        .iter()
        .find(|event| group_tag(event) == Some(vec![2; 32]))
        .unwrap();
    host.unrouted
        .lock()
        .unwrap()
        .insert(lagging.id.to_bytes().to_vec());
    let (mut runner, _handle) = runner(&host, test_policy());

    ran(runner.step().await);
    let owing: Vec<bool> = chats
        .routes
        .iter()
        .map(|route| !chats.debt(route).is_empty())
        .collect();
    assert_eq!(owing, [false, true, false]);
    host.unrouted.lock().unwrap().clear();
    for _ in 0..3 {
        run_until_idle(&mut runner, 6).await;
        chats.clock.advance_to(chats.clock.now() + 60);
    }
    assert_eq!(chats.owing(), 0);
}

/// A slow connection cuts the shared fetch. What came is kept for every chat,
/// it proves nothing, one chat takes the verdict and the next request asks for
/// less.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_partial_reply_keeps_every_chats_events() {
    let chats = Chats::missing(3, |_| 10);
    let relay = chats.relay().carrying(12).build();
    let host = chats.host(&relay);
    let policy = test_policy();
    let (mut runner, _handle) = runner(&host, policy);

    assert_eq!(ran(runner.step().await).outcome, Outcome::Narrowed);
    assert_eq!(chats.owing(), 3);
    let kept: u64 = chats
        .routes
        .iter()
        .map(|route| chats.account.staged_events(route))
        .sum();
    assert_eq!(kept, 12);
    for route in &chats.routes {
        let width = chats.account.unit(route, RELAY).slice_width_seconds;
        assert!(width.is_some_and(|width| width <= HOUR / 2), "{width:?}");
    }
    assert_eq!(chats.account.usage(chats.clock.now()).attempts, 1);
    for _ in 0..4 {
        run_until_idle(&mut runner, 20).await;
        chats.clock.advance_to(chats.clock.now() + 60);
    }
    chats.assert_done();
    let mut delivered = relay.delivered.lock().unwrap().clone();
    let all = delivered.len();
    delivered.sort_unstable();
    delivered.dedup();
    assert_eq!(delivered.len(), all, "an event was fetched twice");
}

/// A single second cannot be asked for in parts, and what came of it can all be
/// other chats' events. Nobody is struck: the chats of that second compare alone,
/// the first of them at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_partial_reply_for_one_second_strikes_nobody() {
    let chats = Chats::owing_last(1, 3, |byte| if byte == 1 { 0 } else { 3 });
    let relay = chats.relay().carrying(4).build();
    let host = chats.host(&relay);
    let (mut runner, _handle) = runner(&host, test_policy());

    assert_eq!(ran(runner.step().await).outcome, Outcome::Unanswered);
    assert_eq!(named(&relay), [[1, 2, 3]]);
    assert_eq!(relay.delivered.lock().unwrap().len(), 4);
    assert_eq!(chats.owing(), 3);
    assert_eq!(chats.account.usage(chats.clock.now()).attempts, 0);
    chats.assert_nobody_struck();

    run_until_idle(&mut runner, 5).await;
    assert_eq!(named(&relay)[1..], [[1], [2], [3]]);
    assert_eq!(relay.delivered.lock().unwrap().len(), 6);
    chats.assert_nobody_struck();
    chats.assert_done();
}

fn assert_route_charged_bytes(account: &Account, route: &Route, now: u64, expected: u64) {
    let mut unit = test_policy().unit;
    unit.max_route_attempts_per_hour = u64::MAX;
    if expected == 0 {
        unit.max_route_event_bytes_per_hour = 1;
        assert_eq!(
            account.schedule(route, &unit, now).paused_until_seconds,
            None,
            "{route:?} should have been charged 0 bytes"
        );
        return;
    }
    unit.max_route_event_bytes_per_hour = expected;
    assert!(
        account
            .schedule(route, &unit, now)
            .paused_until_seconds
            .is_some(),
        "{route:?} should have been charged at least {expected} bytes"
    );
    unit.max_route_event_bytes_per_hour = expected + 1;
    assert_eq!(
        account.schedule(route, &unit, now).paused_until_seconds,
        None,
        "{route:?} should have been charged at most {expected} bytes"
    );
}

/// The account pays for the shared bytes once, and each chat for its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_combined_fetch_is_charged_once() {
    let chats = Chats::missing(3, u64::from);
    let relay = chats.relay().build();
    let host = chats.host(&relay);
    let (mut runner, _handle) = runner(&host, test_policy());

    ran(runner.step().await);
    let bytes: u64 = chats
        .missing
        .iter()
        .map(|event| event.as_json().len() as u64)
        .sum();
    assert_eq!(chats.account.usage(chats.clock.now()).event_bytes, bytes);
    for (idx, route) in chats.routes.iter().enumerate() {
        let tag = vec![(idx + 1) as u8; 32];
        let route_bytes: u64 = chats
            .missing
            .iter()
            .filter(|event| group_tag(event) == Some(tag.clone()))
            .map(|event| event.as_json().len() as u64)
            .sum();
        assert_route_charged_bytes(&chats.account, route, chats.clock.now(), route_bytes);
    }
}

/// Matched bytes are attributed per group before staging-eligibility filtering,
/// so events dropped as outside one group's owed/covered ranges (e.g., inside
/// its standing live tail) never get charged to a quiet peer while the account
/// still pays once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropped_live_tail_events_are_attributed_to_their_own_group() {
    for quiet_misses in [0u64, 1u64] {
        let chats = Chats::missing(2, |byte| if byte == 1 { quiet_misses } else { 0 });
        let live_tail_event = Event::new(
            EventId::from_byte_array([0xAB; 32]),
            *PUBKEY,
            Timestamp::from_secs(chats.t0 - 2),
            Kind::from(GROUP_MESSAGE_KIND),
            [Tag::parse(["h", hex::encode([2u8; 32]).as_str()]).unwrap()],
            "x".repeat(2_048),
            Signature::from_byte_array([1; 64]),
        );
        let dropped_bytes = live_tail_event.as_json().len() as u64;
        let quiet_bytes: u64 = chats
            .missing
            .iter()
            .map(|event| event.as_json().len() as u64)
            .sum();
        let mut relay = chats.relay();
        relay.events.push(live_tail_event.clone());
        let relay = relay.build();
        let host = chats.host(&relay);
        // Group 1 owes through `t0 - 1`; group 2's standing live tail begins
        // at `t0 - 5`, so `live_tail_event` (at `t0 - 2`) falls inside the
        // joined window but outside group 2's owed and durably covered ranges.
        host.tails.stand(&chats.routes[0], RELAY, chats.t0);
        host.tails.stand(&chats.routes[1], RELAY, chats.t0 - 5);
        let (mut runner, _handle) = runner(&host, test_policy());

        ran(runner.step().await);
        assert_eq!(sizes(&relay), [2]);
        assert_eq!(
            chats.account.usage(chats.clock.now()).event_bytes,
            quiet_bytes + dropped_bytes
        );
        assert_route_charged_bytes(
            &chats.account,
            &chats.routes[0],
            chats.clock.now(),
            quiet_bytes,
        );
        assert_route_charged_bytes(
            &chats.account,
            &chats.routes[1],
            chats.clock.now(),
            dropped_bytes,
        );
        assert!(
            chats
                .account
                .admitted()
                .iter()
                .all(|(_, id)| *id != live_tail_event.id.to_bytes().to_vec()),
            "live-tail event must not be staged/admitted"
        );
    }
}

/// An initially wider combined comparison that narrows internally to one second
/// after exact-cap replies before receiving a partial reply must still treat
/// that reply as a one-second partial: refund everyone (0 attempts, 0 strikes)
/// and fall back to single-group comparisons.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wider_comparison_narrowed_to_one_second_before_a_partial_reply_strikes_nobody() {
    let (account, clock, t0) = timed_account();
    let floor = t0 - 4;
    let routes = [group(1), group(2), group(3)];

    let g1_held = event([1; 32], floor);
    let g2_held = event([2; 32], floor + 3);
    let g3_held = event([3; 32], floor + 3);
    account.hold(&routes[0], std::slice::from_ref(&g1_held));
    account.hold(&routes[1], std::slice::from_ref(&g2_held));
    account.hold(&routes[2], std::slice::from_ref(&g3_held));
    for route in &routes {
        account.rechecked(route, RELAY, t0);
    }

    // At `floor` (1s): 1 held (g1) + 3 missing (g2) + 3 missing (g3) = 7 < cap 8.
    // At `[floor, floor + 1]` (2s): 7 + 2 missing (g2) = 9 >= cap 8 -> narrows to 1s.
    // At `[floor, floor + 3]` (4s): 9 + 1 missing (g3) + 2 held = 12 >= cap 8 -> narrows to 2s.
    let mut missing = Vec::new();
    for _ in 0..3 {
        missing.push(event([2; 32], floor));
        missing.push(event([3; 32], floor));
    }
    for _ in 0..2 {
        missing.push(event([2; 32], floor + 1));
    }
    missing.push(event([3; 32], floor + 2));

    let all: Vec<Event> = [g1_held, g2_held, g3_held]
        .into_iter()
        .chain(missing.iter().cloned())
        .collect();
    let relay = ModelRelay::new(RELAY, caps(8, true))
        .with_events(all)
        .with_group_batching()
        .cutting_sets()
        .carrying(4)
        .checking(&account)
        .build();
    let host = account.live_route_host(
        &clock,
        &routes.iter().collect::<Vec<_>>(),
        &relay,
        floor,
        t0,
    );
    let (mut runner, _handle) = runner(&host, test_policy());

    assert_eq!(ran(runner.step().await).outcome, Outcome::Unanswered);
    assert_eq!(
        relay.comparisons(),
        vec![
            SweepRange {
                since: floor,
                until: floor + 3,
            },
            SweepRange {
                since: floor,
                until: floor + 1,
            },
            SweepRange {
                since: floor,
                until: floor,
            },
        ]
    );
    assert_eq!(named(&relay), vec![vec![1, 2, 3]; 3]);
    assert_eq!(relay.delivered.lock().unwrap().len(), 4);
    assert_eq!(account.usage(clock.now()).attempts, 0);
    for route in &routes {
        let unit = account.unit(route, RELAY);
        assert_eq!((unit.no_progress, unit.backoff_step), (0, 0));
    }

    run_until_idle(&mut runner, 10).await;
    assert!(
        named(&relay)[3..].iter().all(|groups| groups.len() == 1),
        "expected single-group fallback after narrowed 1s partial reply: {:?}",
        named(&relay)
    );
    for route in &routes {
        assert!(account.debt(route, RELAY, t0 - 1).is_empty());
        let unit = account.unit(route, RELAY);
        assert_eq!((unit.no_progress, unit.backoff_step), (0, 0));
    }
    let admitted: BTreeSet<_> = account.admitted().into_iter().map(|(_, id)| id).collect();
    assert_eq!(
        admitted,
        missing
            .iter()
            .map(|event| event.id.to_bytes().to_vec())
            .collect()
    );
}

/// A collecting post-join group without a standing live tail must not be
/// extended past its post-join cutoff to join a peer's wider window, avoiding
/// wasted fetches that would be discarded outside its allowed range.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_collecting_group_without_a_live_tail_is_not_extended_past_its_cutoff() {
    let (account, clock, t0) = timed_account();
    let floor = t0 - HOUR;
    let cutoff = t0 - 600;
    let routes = [group(1), group(2)];

    let g1_held = event([1; 32], floor + 10);
    let g2_held = event([2; 32], floor + 10);
    let g1_old_missing = event([1; 32], floor + 20);
    let g1_new_missing = event([1; 32], cutoff + 60);
    let g2_allowed_missing = event([2; 32], floor + 30);
    let g2_after_cutoff = Event::new(
        EventId::from_byte_array([0xCD; 32]),
        *PUBKEY,
        Timestamp::from_secs(cutoff + 60),
        Kind::from(GROUP_MESSAGE_KIND),
        [Tag::parse(["h", hex::encode([2u8; 32]).as_str()]).unwrap()],
        "y".repeat(2_048),
        Signature::from_byte_array([1; 64]),
    );

    account.hold(&routes[0], std::slice::from_ref(&g1_held));
    account.hold(&routes[1], std::slice::from_ref(&g2_held));
    for route in &routes {
        account.goal(route, floor);
        account.rechecked(route, RELAY, t0);
    }

    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(vec![
            g1_held,
            g2_held,
            g1_old_missing.clone(),
            g1_new_missing.clone(),
            g2_allowed_missing.clone(),
            g2_after_cutoff.clone(),
        ])
        .with_group_batching()
        .checking(&account)
        .build();
    let host = account.route_host(&clock, &routes.iter().collect::<Vec<_>>(), &relay);
    // Peer group 1 has a standing live tail at `t0`; collecting group 2 has
    // only a post-join cutoff at `cutoff` and no standing live tail.
    host.tails.stand(&routes[0], RELAY, t0);
    host.tails.collect(&routes[1], cutoff);
    let (mut runner, _handle) = runner(&host, test_policy());

    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    assert_eq!(named(&relay), vec![vec![1, 2], vec![1]]);
    assert_eq!(
        relay.comparisons(),
        vec![
            SweepRange {
                since: floor,
                until: cutoff,
            },
            SweepRange {
                since: cutoff + 1,
                until: t0 - 1,
            },
        ]
    );

    let fetched = relay.fetched_ids();
    assert!(
        !fetched.contains(&g2_after_cutoff.id),
        "collecting group without a live tail must not fetch events past its cutoff"
    );
    assert!(fetched.contains(&g1_old_missing.id));
    assert!(fetched.contains(&g1_new_missing.id));
    assert!(fetched.contains(&g2_allowed_missing.id));

    let g1_bytes = g1_old_missing.as_json().len() as u64 + g1_new_missing.as_json().len() as u64;
    let g2_bytes = g2_allowed_missing.as_json().len() as u64;
    assert_eq!(account.usage(clock.now()).event_bytes, g1_bytes + g2_bytes);
    assert_route_charged_bytes(&account, &routes[0], clock.now(), g1_bytes);
    assert_route_charged_bytes(&account, &routes[1], clock.now(), g2_bytes);

    idle(runner.step().await);
    assert!(account.debt(&routes[0], RELAY, t0 - 1).is_empty());
    assert!(account.debt(&routes[1], RELAY, cutoff).is_empty());
}

/// Sixteen chats on two relays that compare, after a reconnect. The second
/// relay is asked once the first one's events are held, so every chat compares
/// there; that took one exchange per chat (mdk#5119). The times are the median
/// ones of the issue.
// Paused as `a_slow_comparison_leaves_its_fetch_time_to_finish`.
#[tokio::test(start_paused = true)]
async fn two_relays_bring_sixteen_active_chats_up_to_date() {
    let chats = Chats::new(16);
    let events: Vec<_> = chats.held.iter().chain(&chats.missing).cloned().collect();
    let [first, second] = [RELAY, OTHER_RELAY].map(|url| {
        ModelRelay::new(url, caps(500, true))
            .with_events(events.clone())
            .with_group_batching()
            .with_latency(Duration::from_millis(258))
            .comparing_slower_by(Duration::from_millis(479))
            .build()
    });
    let routes = chats
        .routes
        .iter()
        .map(|route| required(route, &[RELAY, OTHER_RELAY]))
        .collect();
    let host = TestHost::new(&chats.account, &chats.clock, routes, &[&first, &second]);
    for route in &chats.routes {
        chats.account.goal(route, chats.floor);
        chats.account.rechecked(route, OTHER_RELAY, chats.t0);
        for relay in [RELAY, OTHER_RELAY] {
            host.tails.stand(route, relay, chats.t0);
        }
    }
    let (mut runner, _handle) = runner(&host, test_policy());

    let started = tokio::time::Instant::now();
    run_until_idle(&mut runner, 40).await;
    let took = started.elapsed();
    chats.assert_done();
    for route in &chats.routes {
        assert!(
            chats
                .account
                .debt(route, OTHER_RELAY, chats.t0 - 1)
                .is_empty()
        );
    }
    let comparisons = [&first, &second].map(|relay| relay.comparisons().len());
    assert_eq!(comparisons, [1, 1]);
    assert!(took < Duration::from_secs(3), "{took:?}");
}

/// A peer owing an older gap alongside a recent-joining first-picked chat is
/// omitted by `plan_batch` without being charged an attempt, while kept peers
/// re-index cleanly into the remaining batch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_with_an_older_gap_is_omitted_without_charging_an_attempt() {
    let (account, clock, t0) = timed_account();
    let joined = t0 - HOUR;
    let routes = [group(1), group(2), group(3)];
    let held = vec![
        event([1; 32], joined + 610),
        event([2; 32], joined + 610),
        event([3; 32], joined + 610),
    ];
    let missing = vec![
        event([1; 32], joined + 620),
        event([2; 32], joined + 100),
        event([2; 32], joined + 620),
        event([3; 32], joined + 620),
    ];
    for (route, item) in routes.iter().zip(&held) {
        account.hold(route, std::slice::from_ref(item));
        account.rechecked(route, RELAY, t0);
    }
    account.goal(&routes[0], joined + 600);
    account.live_boundary(&routes[0], RELAY, joined + 651, t0 - 1);
    account.goal(&routes[1], joined);
    account.live_boundary(&routes[1], RELAY, joined + 701, t0 - 1);
    account.goal(&routes[2], joined + 600);

    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(held.iter().chain(&missing).cloned().collect())
        .with_group_batching()
        .checking(&account)
        .build();
    let host = account.route_host(&clock, &routes.iter().collect::<Vec<_>>(), &relay);
    for route in &routes {
        host.tails.stand(route, RELAY, t0);
    }
    let (mut runner, _handle) = runner(&host, test_policy());

    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    assert_eq!(named(&relay), [[1, 3]]);
    assert_eq!(account.usage(clock.now()).attempts, 2);
    assert_eq!(account.unit(&routes[1], RELAY).last_served_at_seconds, None);
    assert_eq!(
        account.debt(&routes[1], RELAY, t0 - 1),
        [range(joined, joined + 700)]
    );

    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    assert_eq!(named(&relay), vec![vec![1, 3], vec![2]]);
    idle(runner.step().await);
    for route in &routes {
        assert!(account.debt(route, RELAY, t0 - 1).is_empty());
    }
    let admitted: BTreeSet<_> = account.admitted().into_iter().map(|(_, id)| id).collect();
    assert_eq!(
        admitted,
        missing
            .iter()
            .map(|event| event.id.to_bytes().to_vec())
            .collect()
    );
}

/// Asymmetric debt across a multi-day span keeps `plan_batch` inventory reads
/// bounded by `MAX_BATCH_HELD`: both when 15 peers hold substantial covered
/// history across the primary's 10-day span and when the primary holds
/// substantial covered history across an older peer's 10-day span.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn asymmetric_debt_with_substantial_covered_history_bounds_inventory_reads() {
    static INVENTORY_ROW_READS: AtomicUsize = AtomicUsize::new(0);
    static STAGED_ROW_READS: AtomicUsize = AtomicUsize::new(0);
    fn count_inventory_rows(event: rusqlite::trace::TraceEvent<'_>) {
        if let rusqlite::trace::TraceEvent::Row(stmt) = event {
            let sql = stmt.sql();
            if sql.contains("FROM transport_reconciliation_items") {
                INVENTORY_ROW_READS.fetch_add(1, Ordering::Relaxed);
            } else if sql
                .contains("SELECT event_id, created_at_seconds FROM account_recovery_staged")
            {
                STAGED_ROW_READS.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    let reset_counts = || {
        INVENTORY_ROW_READS.store(0, Ordering::Relaxed);
        STAGED_ROW_READS.store(0, Ordering::Relaxed);
    };
    let total_reads =
        || INVENTORY_ROW_READS.load(Ordering::Relaxed) + STAGED_ROW_READS.load(Ordering::Relaxed);

    // Subcase 1: primary owes 10 days ago, 15 peers owe 10 minutes with 1,000
    // covered items each (15,000 total > MAX_BATCH_HELD).
    {
        let (account, clock, t0) = timed_account();
        let oldest = t0 - 10 * DAY;
        let recent_since = t0 - 600;
        let routes: Vec<Route> = (1..=16).map(group).collect();
        let mut held = Vec::new();
        let mut missing = Vec::new();

        let g1_held = event([1; 32], oldest + 10);
        let g1_missing = event([1; 32], oldest + 20);
        account.hold(&routes[0], std::slice::from_ref(&g1_held));
        account.live_boundary(&routes[0], RELAY, oldest + 300, t0 - 1);
        held.push(g1_held);
        missing.push(g1_missing);

        for (byte, route) in (2u8..=16).zip(&routes[1..]) {
            let recent_held = event([byte; 32], recent_since + 10);
            let recent_missing = event([byte; 32], recent_since + 20);
            let covered_items = spread([byte; 32], oldest + 1, recent_since, 1_000);
            account.hold(route, std::slice::from_ref(&recent_held));
            account.hold(route, &covered_items);
            account.live_boundary(route, RELAY, oldest, recent_since - 1);
            held.push(recent_held);
            held.extend(covered_items);
            missing.push(recent_missing);
        }
        for route in &routes {
            account.rechecked(route, RELAY, t0);
        }

        let relay = ModelRelay::new(RELAY, caps(500, true))
            .with_events(held.iter().chain(&missing).cloned().collect())
            .with_group_batching()
            .checking(&account)
            .build();
        let host = account.live_route_host(
            &clock,
            &routes.iter().collect::<Vec<_>>(),
            &relay,
            oldest,
            t0,
        );
        let (mut runner, _handle) = runner(&host, test_policy());

        reset_counts();
        account
            ._storage
            .trace_queries_for_test(
                rusqlite::trace::TraceEventCodes::SQLITE_TRACE_ROW,
                Some(count_inventory_rows),
            )
            .unwrap();
        let ran_step = ran(runner.step().await);
        account
            ._storage
            .trace_queries_for_test(rusqlite::trace::TraceEventCodes::empty(), None)
            .unwrap();

        assert_eq!(ran_step.outcome, Outcome::Advanced);
        let row_reads = total_reads();
        assert!(
            row_reads <= compare::MAX_BATCH_HELD + 1,
            "inventory reads were unbounded: {row_reads} rows read across 15,000 covered items"
        );
        assert_eq!(named(&relay), [vec![1], (2u8..=16).collect()]);
        idle(runner.step().await);
        for route in &routes {
            assert!(account.debt(route, RELAY, t0 - 1).is_empty());
        }
    }

    // Subcase 2: primary owes 5 minutes with >MAX_BATCH_HELD covered items, and
    // peer owes 10 days; joining hits the bound early and drops the older peer.
    {
        let (account, clock, t0) = timed_account();
        let oldest = t0 - 10 * DAY;
        let recent_since = t0 - 300;
        let routes = [group(1), group(2)];

        let g1_held = event([1; 32], recent_since + 10);
        let g1_missing = event([1; 32], recent_since + 20);
        let g1_covered = spread(
            [1; 32],
            oldest + 1,
            recent_since,
            (compare::MAX_BATCH_HELD + 500) as u64,
        );
        account.hold(&routes[0], std::slice::from_ref(&g1_held));
        account.hold(&routes[0], &g1_covered);
        account.live_boundary(&routes[0], RELAY, oldest, recent_since - 1);

        let g2_held = event([2; 32], oldest + 10);
        let g2_missing = event([2; 32], recent_since + 30);
        account.hold(&routes[1], std::slice::from_ref(&g2_held));

        for route in &routes {
            account.rechecked(route, RELAY, t0);
        }

        let mut relay_events = vec![g1_held, g1_missing.clone(), g2_held, g2_missing.clone()];
        relay_events.extend(g1_covered);
        let relay = ModelRelay::new(RELAY, caps(500, true))
            .with_events(relay_events)
            .with_group_batching()
            .checking(&account)
            .build();
        let host = account.live_route_host(
            &clock,
            &routes.iter().collect::<Vec<_>>(),
            &relay,
            oldest,
            t0,
        );
        let (mut runner, _handle) = runner(&host, test_policy());

        reset_counts();
        account
            ._storage
            .trace_queries_for_test(
                rusqlite::trace::TraceEventCodes::SQLITE_TRACE_ROW,
                Some(count_inventory_rows),
            )
            .unwrap();
        let ran_step = ran(runner.step().await);
        account
            ._storage
            .trace_queries_for_test(rusqlite::trace::TraceEventCodes::empty(), None)
            .unwrap();

        assert_eq!(ran_step.outcome, Outcome::Advanced);
        let row_reads = total_reads();
        assert!(
            row_reads <= compare::MAX_BATCH_HELD + 1,
            "inventory reads were unbounded: {row_reads} rows read"
        );
        assert_eq!(named(&relay), [[1]]);
        assert_eq!(account.usage(clock.now()).attempts, 1);

        assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
        assert_eq!(named(&relay), [[1], [2]]);
        idle(runner.step().await);
        for route in &routes {
            assert!(account.debt(route, RELAY, t0 - 1).is_empty());
        }
    }

    // Subcase 3: three successive owed windows across three groups with
    // substantial covered history in neighboring intervals share one single
    // `MAX_BATCH_HELD` inventory-read budget rather than resetting per join.
    {
        let (account, clock, t0) = timed_account();
        let w1_since = t0 - 3 * DAY;
        let w1_until = w1_since + 300;
        let w2_since = t0 - 2 * DAY;
        let w2_until = w2_since + 300;
        let w3_since = t0 - DAY;
        let w3_until = w3_since + 300;
        let routes = [group(1), group(2), group(3)];

        let g1_held = event([1; 32], w1_since + 10);
        let g1_missing = event([1; 32], w1_since + 20);
        let g2_held = event([2; 32], w2_since + 10);
        let g2_missing = event([2; 32], w2_since + 20);
        let g3_held = event([3; 32], w3_since + 10);
        let g3_missing = event([3; 32], w3_since + 20);

        let g2_covered = spread(
            [2; 32],
            w1_since + 1,
            w2_since - 1,
            (compare::MAX_BATCH_HELD + 500) as u64,
        );
        let g3_covered = spread(
            [3; 32],
            w2_since + 1,
            w3_since - 1,
            (compare::MAX_BATCH_HELD + 500) as u64,
        );

        account.hold(&routes[0], std::slice::from_ref(&g1_held));
        account.live_boundary(&routes[0], RELAY, w1_until + 1, t0 - 1);

        account.hold(&routes[1], std::slice::from_ref(&g2_held));
        account.hold(&routes[1], &g2_covered);
        account.live_boundary(&routes[1], RELAY, w1_since, w2_since - 1);
        account.live_boundary(&routes[1], RELAY, w2_until + 1, t0 - 1);

        account.hold(&routes[2], std::slice::from_ref(&g3_held));
        account.hold(&routes[2], &g3_covered);
        account.live_boundary(&routes[2], RELAY, w1_since, w3_since - 1);
        account.live_boundary(&routes[2], RELAY, w3_until + 1, t0 - 1);

        for route in &routes {
            account.rechecked(route, RELAY, t0);
        }

        let mut relay_events = vec![
            g1_held,
            g1_missing.clone(),
            g2_held,
            g2_missing.clone(),
            g3_held,
            g3_missing.clone(),
        ];
        relay_events.extend(g2_covered);
        relay_events.extend(g3_covered);
        let relay = ModelRelay::new(RELAY, caps(500, true))
            .with_events(relay_events)
            .with_group_batching()
            .checking(&account)
            .build();
        let host = account.live_route_host(
            &clock,
            &routes.iter().collect::<Vec<_>>(),
            &relay,
            w1_since,
            t0,
        );
        let (mut runner, _handle) = runner(&host, test_policy());

        reset_counts();
        account
            ._storage
            .trace_queries_for_test(
                rusqlite::trace::TraceEventCodes::SQLITE_TRACE_ROW,
                Some(count_inventory_rows),
            )
            .unwrap();
        let ran_step = ran(runner.step().await);
        account
            ._storage
            .trace_queries_for_test(rusqlite::trace::TraceEventCodes::empty(), None)
            .unwrap();

        assert_eq!(ran_step.outcome, Outcome::Advanced);
        let row_reads = total_reads();
        assert!(
            row_reads <= compare::MAX_BATCH_HELD + 1,
            "successive window joins must share one read budget: read {row_reads} rows"
        );
        assert_eq!(named(&relay), [[1], [2], [3]]);
        idle(runner.step().await);
        for route in &routes {
            assert!(account.debt(route, RELAY, t0 - 1).is_empty());
        }
    }

    // Subcase 4: a peer with two separated owed ranges and 15,000 covered items
    // between them must not materialize that covered gap during peer planning.
    {
        let (account, clock, t0) = timed_account();
        let oldest = t0 - 10 * DAY;
        let recent_since = t0 - 300;
        let routes = [group(1), group(2)];

        let g1_held = event([1; 32], oldest + 10);
        let g1_missing = event([1; 32], oldest + 20);
        account.hold(&routes[0], std::slice::from_ref(&g1_held));
        account.live_boundary(&routes[0], RELAY, oldest + 300, t0 - 1);

        let g2_old_held = event([2; 32], oldest + 10);
        let g2_old_missing = event([2; 32], oldest + 20);
        let g2_recent_held = event([2; 32], recent_since + 10);
        let g2_recent_missing = event([2; 32], recent_since + 20);
        let g2_gap_covered = spread([2; 32], oldest + 300, recent_since - 1, 15_000);
        account.hold(&routes[1], std::slice::from_ref(&g2_old_held));
        account.hold(&routes[1], std::slice::from_ref(&g2_recent_held));
        account.hold(&routes[1], &g2_gap_covered);
        account.live_boundary(&routes[1], RELAY, oldest + 300, recent_since - 1);

        for route in &routes {
            account.rechecked(route, RELAY, t0);
        }

        let mut relay_events = vec![
            g1_held,
            g1_missing.clone(),
            g2_old_held,
            g2_old_missing.clone(),
            g2_recent_held,
            g2_recent_missing.clone(),
        ];
        relay_events.extend(g2_gap_covered);
        let relay = ModelRelay::new(RELAY, caps(500, true))
            .with_events(relay_events)
            .with_group_batching()
            .checking(&account)
            .build();
        let host = account.live_route_host(
            &clock,
            &routes.iter().collect::<Vec<_>>(),
            &relay,
            oldest,
            t0,
        );
        let (mut runner, _handle) = runner(&host, test_policy());

        reset_counts();
        account
            ._storage
            .trace_queries_for_test(
                rusqlite::trace::TraceEventCodes::SQLITE_TRACE_ROW,
                Some(count_inventory_rows),
            )
            .unwrap();
        let ran_step = ran(runner.step().await);
        account
            ._storage
            .trace_queries_for_test(rusqlite::trace::TraceEventCodes::empty(), None)
            .unwrap();

        assert_eq!(ran_step.outcome, Outcome::Advanced);
        let row_reads = total_reads();
        assert!(
            row_reads <= compare::MAX_BATCH_HELD + 1,
            "peer with separated debts must not read unbounded covered gap: read {row_reads} rows"
        );
        assert_eq!(named(&relay), vec![vec![1, 2], vec![2]]);
        idle(runner.step().await);
        for route in &routes {
            assert!(account.debt(route, RELAY, t0 - 1).is_empty());
        }
    }

    // Subcase 5: the same separated-gaps group FIRST (as primary) must use
    // budgeted debt-only primary reads so its covered gap does not exhaust the
    // shared budget or exclude peers.
    {
        let (account, clock, t0) = timed_account();
        let oldest = t0 - 10 * DAY;
        let recent_since = t0 - 300;
        let routes = [group(1), group(2)];

        let g1_old_held = event([1; 32], oldest + 10);
        let g1_old_missing = event([1; 32], oldest + 20);
        let g1_recent_held = event([1; 32], recent_since + 10);
        let g1_recent_missing = event([1; 32], recent_since + 20);
        let g1_gap_covered = spread([1; 32], oldest + 300, recent_since - 1, 15_000);
        account.hold(&routes[0], std::slice::from_ref(&g1_old_held));
        account.hold(&routes[0], std::slice::from_ref(&g1_recent_held));
        account.hold(&routes[0], &g1_gap_covered);
        account.live_boundary(&routes[0], RELAY, oldest + 300, recent_since - 1);

        let g2_held = event([2; 32], oldest + 10);
        let g2_missing = event([2; 32], oldest + 20);
        account.hold(&routes[1], std::slice::from_ref(&g2_held));
        account.live_boundary(&routes[1], RELAY, oldest + 300, t0 - 1);

        for route in &routes {
            account.rechecked(route, RELAY, t0);
        }

        let mut relay_events = vec![
            g1_old_held,
            g1_old_missing.clone(),
            g1_recent_held,
            g1_recent_missing.clone(),
            g2_held,
            g2_missing.clone(),
        ];
        relay_events.extend(g1_gap_covered);
        let relay = ModelRelay::new(RELAY, caps(500, true))
            .with_events(relay_events)
            .with_group_batching()
            .checking(&account)
            .build();
        let host = account.live_route_host(
            &clock,
            &routes.iter().collect::<Vec<_>>(),
            &relay,
            oldest,
            t0,
        );
        let (mut runner, _handle) = runner(&host, test_policy());

        reset_counts();
        account
            ._storage
            .trace_queries_for_test(
                rusqlite::trace::TraceEventCodes::SQLITE_TRACE_ROW,
                Some(count_inventory_rows),
            )
            .unwrap();
        let ran_step = ran(runner.step().await);
        account
            ._storage
            .trace_queries_for_test(rusqlite::trace::TraceEventCodes::empty(), None)
            .unwrap();

        assert_eq!(ran_step.outcome, Outcome::Advanced);
        let row_reads = total_reads();
        assert!(
            row_reads <= compare::MAX_BATCH_HELD + 1,
            "primary with separated debts must not read unbounded covered gap: read {row_reads} rows"
        );
        assert_eq!(named(&relay), vec![vec![1, 2], vec![1]]);
        idle(runner.step().await);
        for route in &routes {
            assert!(account.debt(route, RELAY, t0 - 1).is_empty());
        }
    }

    // Subcase 6: when the primary's OWN owed inventory exceeds MAX_BATCH_HELD,
    // it retains single-group fallback instead of being dropped.
    {
        let (account, clock, t0) = timed_account();
        let floor = t0 - DAY;
        let routes = [group(1), group(2)];

        let g1_held = spread([1; 32], floor, t0, (compare::MAX_BATCH_HELD + 100) as u64);
        let g1_missing = event([1; 32], floor + 10);
        account.hold(&routes[0], &g1_held);

        let g2_held = event([2; 32], floor + 10);
        let g2_missing = event([2; 32], floor + 20);
        account.hold(&routes[1], std::slice::from_ref(&g2_held));

        for route in &routes {
            account.rechecked(route, RELAY, t0);
        }

        let mut relay_events = g1_held;
        relay_events.extend([g1_missing, g2_held, g2_missing]);
        let relay = ModelRelay::new(RELAY, caps(500, true))
            .with_events(relay_events)
            .with_group_batching()
            .checking(&account)
            .build();
        let host = account.live_route_host(
            &clock,
            &routes.iter().collect::<Vec<_>>(),
            &relay,
            floor,
            t0,
        );
        let (mut runner, _handle) = runner(&host, test_policy());

        assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
        assert!(
            named(&relay).iter().all(|groups| groups == &[1]),
            "over-cap primary must fall back to single-group comparison: {:?}",
            named(&relay)
        );
        assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
        assert_eq!(named(&relay).last(), Some(&vec![2]));
        idle(runner.step().await);
        for route in &routes {
            assert!(account.debt(route, RELAY, t0 - 1).is_empty());
        }
    }

    // Subcase 7: once `read_budget` hits zero across combined inventory and
    // `account_recovery_staged` reads, repeated failed joins across additional
    // windows must not issue further `LIMIT 1` reads past `MAX_BATCH_HELD + 1`.
    {
        let (account, clock, t0) = timed_account();
        let routes: Vec<Route> = (1..=6).map(group).collect();
        let windows: Vec<(u64, u64)> = (0..6u64)
            .map(|i| {
                let since = t0 - (6 - i) * DAY;
                (since, since + 300)
            })
            .collect();
        let oldest = windows[0].0;
        let mut relay_events = Vec::new();

        for (index, (&(w_since, w_until), route)) in windows.iter().zip(&routes).enumerate() {
            let byte = (index + 1) as u8;
            let held = event([byte; 32], w_since + 10);
            let missing = event([byte; 32], w_since + 20);
            account.hold(route, std::slice::from_ref(&held));
            relay_events.push(held);
            relay_events.push(missing);

            if index > 0 {
                account.live_boundary(route, RELAY, oldest, w_since - 1);
            }
            if index == 1 {
                // Exhaust most of the shared budget via inventory on [w1, w2),
                // then exhaust the rest via staged rows on (w2, w3) above g2's
                // admission frontier so admission drains nothing before begin.
                let g2_covered = spread(
                    [2; 32],
                    oldest + 1,
                    w_since - 1,
                    (compare::MAX_BATCH_HELD - 200) as u64,
                );
                account.hold(route, &g2_covered);
                relay_events.extend(g2_covered);

                let g2_staged = spread([2; 32], w_until + 1, windows[2].0 - 1, 500);
                account.swept(route, RELAY, &g2_staged, w_until + 1, windows[2].0 - 1);
                relay_events.extend(g2_staged);
                account.live_boundary(route, RELAY, windows[2].0, t0 - 1);
            } else {
                account.live_boundary(route, RELAY, w_until + 1, t0 - 1);
                if index >= 2 {
                    let prev_since = windows[index - 1].0;
                    let covered = spread([byte; 32], prev_since + 1, w_since - 1, 50);
                    account.hold(route, &covered);
                    relay_events.extend(covered);
                }
            }
            account.rechecked(route, RELAY, t0);
        }

        let relay = ModelRelay::new(RELAY, caps(16_384, true))
            .with_events(relay_events)
            .with_group_batching()
            .checking(&account)
            .build();
        let host = account.live_route_host(
            &clock,
            &routes.iter().collect::<Vec<_>>(),
            &relay,
            oldest,
            t0,
        );
        let (mut runner, _handle) = runner(&host, test_policy());

        reset_counts();
        account
            ._storage
            .trace_queries_for_test(
                rusqlite::trace::TraceEventCodes::SQLITE_TRACE_ROW,
                Some(count_inventory_rows),
            )
            .unwrap();
        let ran_step = ran(runner.step().await);
        account
            ._storage
            .trace_queries_for_test(rusqlite::trace::TraceEventCodes::empty(), None)
            .unwrap();

        assert_eq!(ran_step.outcome, Outcome::Advanced);
        let staged_reads = STAGED_ROW_READS.load(Ordering::Relaxed);
        let row_reads = total_reads();
        assert!(
            staged_reads > 0,
            "staged recovery rows must be counted against the shared read budget"
        );
        assert!(
            row_reads <= compare::MAX_BATCH_HELD + 1,
            "repeated failed joins after budget exhaustion must stop reading: read {row_reads} rows"
        );
        assert_eq!(
            named(&relay),
            vec![vec![1, 2], vec![3], vec![4], vec![5], vec![6]]
        );
        for route in &routes {
            assert!(account.debt(route, RELAY, t0 - 1).is_empty());
        }
    }
}

/// When `plan_batch` drops older peers (raising the even-share threshold) and
/// the post-trim even-share filter then drops a second peer before recomputing
/// batch windows, replanning must reuse already-loaded per-route inventory
/// without resetting `read_budget` (keeping total SQLite inventory reads within
/// `MAX_BATCH_HELD + 1`) and must charge hourly attempts only for the final
/// surviving batch members.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_plan_batch_even_share_replanning_bounds_inventory_reads_and_attempts() {
    static INVENTORY_ROW_READS: AtomicUsize = AtomicUsize::new(0);
    static STAGED_ROW_READS: AtomicUsize = AtomicUsize::new(0);
    fn count_inventory_rows(event: rusqlite::trace::TraceEvent<'_>) {
        if let rusqlite::trace::TraceEvent::Row(stmt) = event {
            let sql = stmt.sql();
            if sql.contains("FROM transport_reconciliation_items") {
                INVENTORY_ROW_READS.fetch_add(1, Ordering::Relaxed);
            } else if sql
                .contains("SELECT event_id, created_at_seconds FROM account_recovery_staged")
            {
                STAGED_ROW_READS.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    INVENTORY_ROW_READS.store(0, Ordering::Relaxed);
    STAGED_ROW_READS.store(0, Ordering::Relaxed);

    let (account, clock, t0) = timed_account();
    let oldest = t0 - 10 * DAY;
    let mid_since = t0 - 5 * DAY;
    let recent_since = t0 - 300;
    let covered_span_count = compare::MAX_BATCH_HELD / 2 + 500;
    let routes: Vec<Route> = (1u8..=5).map(group).collect();
    let mut relay_events = Vec::new();

    // g1 (fresh primary): 200 owed seconds across two separated windows
    // (`[mid_since, mid_since + 99]` and `[recent_since, recent_since + 99]`),
    // smallest owed total so `pick_many` picks g1 as primary. Its covered gap
    // holds `> MAX_BATCH_HELD / 2` items so any naive reread after resetting
    // `read_budget` would exceed `MAX_BATCH_HELD + 1`.
    let g1_owed_held = [event([1; 32], mid_since), event([1; 32], recent_since + 10)];
    let g1_owed_missing = [
        event([1; 32], mid_since + 20),
        event([1; 32], recent_since + 20),
    ];
    let g1_gap_covered = spread(
        [1; 32],
        mid_since + 100,
        recent_since,
        covered_span_count as u64,
    );
    account.hold(&routes[0], &g1_owed_held);
    account.hold(&routes[0], &g1_gap_covered);
    account.goal(&routes[0], mid_since);
    account.live_boundary(&routes[0], RELAY, mid_since + 100, recent_since - 1);
    account.live_boundary(&routes[0], RELAY, recent_since + 100, t0 - 1);
    account.rechecked(&routes[0], RELAY, t0);
    relay_events.extend(g1_owed_held);
    relay_events.extend(g1_owed_missing);
    relay_events.extend(g1_gap_covered);

    // g2 and g3 (older peers): 500 owed seconds at `[oldest, oldest + 499]`.
    // Because g1's goal starts at `mid_since`, g1 does not know `[oldest, mid_since - 1]`,
    // so `plan_batch` drops both g2 and g3 as older peers.
    for byte in [2u8, 3u8] {
        let route = &routes[usize::from(byte - 1)];
        let held = event([byte; 32], oldest + 10);
        let missing = event([byte; 32], oldest + 20);
        account.hold(route, std::slice::from_ref(&held));
        account.goal(route, oldest);
        account.live_boundary(route, RELAY, oldest + 500, t0 - 1);
        account.rechecked(route, RELAY, t0);
        relay_events.push(held);
        relay_events.push(missing);
    }

    // g4 (nearly-spent peer: 15/60 events remaining) and g5 (fresh peer):
    // 300 owed seconds at `[recent_since, t0 - 1]` with covered `[mid_since, recent_since - 1]`.
    // Before `plan_batch` (5 candidates), threshold is `60 / 5 = 12 <= 15`, so g4
    // enters `plan_batch`; after `plan_batch` drops g2 and g3 (3 surviving),
    // threshold rises to `60 / 3 = 20 > 15`, so post-trim `filter_even_share_peers`
    // drops g4 and replans `[g1, g5]`.
    for (byte, covered_count) in [(4u8, 10u64), (5u8, 50u64)] {
        let route = &routes[usize::from(byte - 1)];
        let held = event([byte; 32], recent_since + 10);
        let missing = event([byte; 32], recent_since + 20);
        let covered = spread([byte; 32], mid_since, recent_since, covered_count);
        account.hold(route, std::slice::from_ref(&held));
        account.hold(route, &covered);
        account.goal(route, mid_since);
        account.live_boundary(route, RELAY, mid_since, recent_since - 1);
        account.rechecked(route, RELAY, t0);
        relay_events.push(held);
        relay_events.push(missing);
        relay_events.extend(covered);
    }

    let relay = ModelRelay::new(RELAY, caps(16_384, true))
        .with_events(relay_events)
        .with_group_batching()
        .checking(&account)
        .build();
    let route_refs: Vec<&Route> = routes.iter().collect();
    let host = account.route_host(&clock, &route_refs, &relay);
    for route in &routes {
        host.tails.stand(route, RELAY, t0);
    }
    let mut policy = test_policy();
    policy.staging.group_events = 60;
    policy.max_quiet_sweep_batch_routes = 16;

    // Confirm all 5 candidates (including 15/60 peer g4) are proposed to `begin_batch`.
    let surveyed = host.survey(policy).await;
    let mut probe_memory = select::Memory::default();
    probe_memory.record_batch_budget(unit_key(&routes[3], RELAY), 45, 450, &policy);
    let PickMany::Units { units, .. } = select::pick_many(
        surveyed,
        &mut probe_memory,
        &PriorityHints::default(),
        clock.now(),
        false,
        &BTreeSet::new(),
        &BTreeSet::new(),
        1,
        &policy,
    ) else {
        panic!("expected eligible units");
    };
    assert_eq!(units[0].primary.key.route, routes[0]);
    assert_eq!(
        units[0].batch_peers.len(),
        4,
        "all 4 peers (g2, g3, g4, g5) must enter begin_batch under 60/5 == 12"
    );
    assert!(
        units[0]
            .batch_peers
            .iter()
            .any(|peer| peer.key.route == routes[3]),
        "15/60 peer g4 must pass pre-plan_batch even-share check"
    );

    let (mut runner, _handle) = runner(&host, policy);
    runner
        .memory
        .record_batch_budget(unit_key(&routes[3], RELAY), 45, 450, &policy);
    let bound = PassBound::within(Duration::from_secs(30));

    account
        ._storage
        .trace_queries_for_test(
            rusqlite::trace::TraceEventCodes::SQLITE_TRACE_ROW,
            Some(count_inventory_rows),
        )
        .unwrap();
    let step = runner.step_within(Some(&bound), false).await;
    account
        ._storage
        .trace_queries_for_test(rusqlite::trace::TraceEventCodes::empty(), None)
        .unwrap();

    assert_eq!(ran(step).outcome, Outcome::Advanced);
    let row_reads =
        INVENTORY_ROW_READS.load(Ordering::Relaxed) + STAGED_ROW_READS.load(Ordering::Relaxed);
    assert!(
        row_reads >= covered_span_count,
        "expected pass 1 to load g1's covered gap ({covered_span_count} items), read {row_reads}"
    );
    assert!(
        row_reads <= compare::MAX_BATCH_HELD + 1,
        "post-plan_batch even-share replanning must not reset read_budget or reread covered inventory: read {row_reads} rows"
    );
    assert_eq!(
        named(&relay),
        vec![vec![1, 5]],
        "final batch must contain only primary g1 and surviving fresh peer g5"
    );
    assert_eq!(
        account.usage(clock.now()).attempts,
        2,
        "only surviving batch members g1 and g5 may be charged hourly attempts (not dropped g2, g3, or g4)"
    );
    assert!(account.debt(&routes[0], RELAY, t0 - 1).is_empty());
    assert!(account.debt(&routes[4], RELAY, t0 - 1).is_empty());
    assert_eq!(
        account.debt(&routes[3], RELAY, t0 - 1),
        [range(recent_since, t0 - 1)],
        "post-trim even-share-excluded peer g4 must keep its debt untouched"
    );
}

/// When clustered differences in a combined comparison trigger a
/// timestamp-guidance probe, the probe's wire bytes stay attributed to the
/// probed events' own group rather than being charged to a quiet peer whose
/// narrowed window admits first, while keeping the account total exact.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timestamp_probe_bytes_stay_attributed_to_the_probed_group() {
    let (account, clock, t0) = timed_account();
    let floor = t0 - 1_000;
    let (g1, g2) = (group(1), group(2));

    let g1_held = event([1; 32], floor);
    let g2_held = event([2; 32], floor);
    account.hold(&g1, std::slice::from_ref(&g1_held));
    account.hold(&g2, std::slice::from_ref(&g2_held));
    account.rechecked(&g1, RELAY, t0);
    account.rechecked(&g2, RELAY, t0);

    // Quiet group 1 misses one early event; busy group 2 misses 100 clustered
    // events inside `[floor + 50, floor + 149]` so the first proportional
    // narrow stays over budget and triggers the timestamp-guidance probe.
    let g1_missing = event([1; 32], floor + 10);
    let g2_missing: Vec<Event> = (0..100)
        .map(|offset| event([2; 32], floor + 50 + offset))
        .collect();

    let mut relay_events = vec![g1_held, g2_held, g1_missing.clone()];
    relay_events.extend(g2_missing);
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(relay_events.clone())
        .with_group_batching()
        .checking(&account)
        .build();
    let host = account.live_route_host(&clock, &[&g1, &g2], &relay, floor, t0);
    let mut policy = test_policy();
    policy.staging.group_events = 20;
    let (mut runner, _handle) = runner(&host, policy);

    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    assert_eq!(sizes(&relay)[0], 2, "both groups compared together");
    assert!(
        relay.comparisons().len() >= 3,
        "clustered differences must narrow and run a timestamp-guided comparison: {:?}",
        relay.comparisons()
    );
    assert!(
        relay.fetched_groups().len() >= 2,
        "probe and narrowed window must perform separate fetches"
    );

    let fetched_list = relay.fetched_ids();
    let fetched_ids: BTreeSet<EventId> = fetched_list.iter().copied().collect();
    assert_eq!(
        fetched_list.len(),
        fetched_ids.len(),
        "probed events must not be fetched twice"
    );
    let by_id: BTreeMap<EventId, &Event> = relay_events.iter().map(|ev| (ev.id, ev)).collect();
    let mut g1_bytes = 0u64;
    let mut g2_bytes = 0u64;
    for id in &fetched_ids {
        let ev = by_id[id];
        let bytes = ev.as_json().len() as u64;
        match group_tag(ev).as_deref() {
            Some(tag) if tag == [1; 32].as_slice() => g1_bytes += bytes,
            Some(tag) if tag == [2; 32].as_slice() => g2_bytes += bytes,
            other => panic!("unexpected group tag: {other:?}"),
        }
    }
    assert_eq!(
        g1_bytes,
        g1_missing.as_json().len() as u64,
        "quiet group 1 must be charged only its own fetched event"
    );
    assert!(
        g2_bytes > 0,
        "busy group 2 must be charged for its probed/fetched cluster events"
    );
    assert_route_bytes(&account, &g1, clock.now(), g1_bytes);
    assert_route_bytes(&account, &g2, clock.now(), g2_bytes);
    assert_eq!(
        account.usage(clock.now()).event_bytes,
        g1_bytes + g2_bytes,
        "account total must equal the exact sum of per-route wire bytes"
    );
}

/// A storage failure during combined comparison staging isolates per-group
/// savepoints (leaving siblings staged and covered while the failing group
/// rolls back) and charges the account's wire bytes exactly once both on a
/// single-group savepoint fault and on a whole-turn staging failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn storage_failure_during_combined_comparison_staging_isolates_groups_and_preserves_bytes() {
    let route_hex = |byte: u8| hex::encode([byte; 32]);

    // Phase 1: sibling route g2 fails on coverage write inside
    // `BatchCompareStage::admit`'s savepoint; g1 and g3 stage and settle
    // cleanly, g2 rolls back its savepoint and backs off locally, and wire
    // bytes are charged once with exact per-route attribution.
    {
        let (account, clock, t0) = timed_account();
        let floor = t0 - HOUR;
        let (g1, g2, g3) = (group(1), group(2), group(3));
        let h1 = event([1; 32], floor + 10);
        let h2 = event([2; 32], floor + 10);
        let h3 = event([3; 32], floor + 10);
        let ev1 = event([1; 32], floor + 120);
        let ev2 = event([2; 32], floor + 240);
        let ev3 = event([3; 32], floor + 360);
        let b1 = ev1.as_json().len() as u64;
        let b2 = ev2.as_json().len() as u64;
        let b3 = ev3.as_json().len() as u64;
        let expected_batch_bytes = b1 + b2 + b3;

        account.hold(&g1, std::slice::from_ref(&h1));
        account.hold(&g2, std::slice::from_ref(&h2));
        account.hold(&g3, std::slice::from_ref(&h3));
        for route in [&g1, &g2, &g3] {
            account.rechecked(route, RELAY, t0);
        }
        let relay = ModelRelay::new(RELAY, caps(500, true))
            .with_events(vec![h1, h2, h3, ev1, ev2, ev3])
            .with_group_batching()
            .checking(&account)
            .build();
        let host = account.live_route_host(&clock, &[&g1, &g2, &g3], &relay, floor, t0);
        let faults = account.fault_connection();
        faults
            .execute_batch(&format!(
                "CREATE TRIGGER fail_g2_coverage BEFORE INSERT ON account_recovery_coverage
                 WHEN NEW.route_id = x'{}'
                 BEGIN SELECT RAISE(ABORT, 'injected g2 coverage fault'); END;",
                route_hex(2)
            ))
            .unwrap();

        let (mut runner, _handle) = runner(&host, test_policy());
        let open = runner.open_attempts();
        let summary = ran(runner.step().await);

        assert_eq!(summary.key.route, g1);
        assert_eq!(summary.outcome, Outcome::Advanced);
        assert_eq!(summary.quanta, 3);
        assert_eq!(summary.advanced, 2);
        assert_eq!(named(&relay), [[1, 2, 3]]);
        assert!(account.debt(&g1, RELAY, t0 - 1).is_empty());
        assert!(account.debt(&g3, RELAY, t0 - 1).is_empty());
        assert_eq!(
            account.debt(&g2, RELAY, t0 - 1),
            vec![range(floor, t0 - 1)],
            "failing group g2's savepoint must certify zero seconds"
        );
        assert_eq!(account.staged_events(&g1), 1);
        assert_eq!(
            account.staged_events(&g2),
            0,
            "failing group g2's savepoint must roll back its staged event"
        );
        assert_eq!(account.staged_events(&g3), 1);
        assert!(open.is_empty());
        let usage = account.usage(clock.now());
        assert_eq!(usage.attempts, 2);
        assert_eq!(
            usage.event_bytes, expected_batch_bytes,
            "wire bytes must be charged exactly once across the batch"
        );
        assert_route_bytes(&account, &g1, clock.now(), b1);
        assert_route_bytes(&account, &g2, clock.now(), b2);
        assert_route_bytes(&account, &g3, clock.now(), b3);

        // Next step drains g1 and g3 while g2 waits on its local backoff.
        assert_eq!(
            idle(runner.step().await),
            Some(t0 + test_policy().local_failure_backoff_seconds(1))
        );

        faults
            .execute_batch("DROP TRIGGER fail_g2_coverage;")
            .unwrap();
        clock.advance(test_policy().local_failure_backoff_seconds(1));
        let retry = ran(runner.step().await);
        assert_eq!(
            (retry.key.route, retry.outcome),
            (g2.clone(), Outcome::Advanced)
        );
        assert!(account.debt(&g2, RELAY, t0 - 1).is_empty());
        assert_eq!(
            account.usage(clock.now()).event_bytes,
            expected_batch_bytes + b2
        );
    }

    // Phase 2: the entire staging worker turn fails (`fail_next_turns(1)`);
    // nothing stages or covers, settlement charges the account's unstaged wire
    // bytes once, and all three groups recover cleanly after local backoff.
    {
        let (account, clock, t0) = timed_account();
        let floor = t0 - HOUR;
        let (g1, g2, g3) = (group(1), group(2), group(3));
        let h1 = event([1; 32], floor + 10);
        let h2 = event([2; 32], floor + 10);
        let h3 = event([3; 32], floor + 10);
        let ev1 = event([1; 32], floor + 120);
        let ev2 = event([2; 32], floor + 240);
        let ev3 = event([3; 32], floor + 360);
        let expected_batch_bytes =
            (ev1.as_json().len() + ev2.as_json().len() + ev3.as_json().len()) as u64;

        account.hold(&g1, std::slice::from_ref(&h1));
        account.hold(&g2, std::slice::from_ref(&h2));
        account.hold(&g3, std::slice::from_ref(&h3));
        for route in [&g1, &g2, &g3] {
            account.rechecked(route, RELAY, t0);
        }
        let relay = ModelRelay::new(RELAY, caps(500, true))
            .with_events(vec![h1, h2, h3, ev1, ev2, ev3])
            .with_group_batching()
            .checking(&account)
            .build();
        let host = account.live_route_host(&clock, &[&g1, &g2, &g3], &relay, floor, t0);
        host.fail_next_turns(1);

        let (mut runner, _handle) = runner(&host, test_policy());
        let open = runner.open_attempts();
        let summary = ran(runner.step().await);

        assert_eq!(summary.key.route, g1);
        assert_eq!(summary.outcome, Outcome::LocalFailure);
        assert_eq!(summary.quanta, 3);
        assert_eq!(summary.advanced, 0);
        assert_eq!(named(&relay), [[1, 2, 3]]);
        for route in [&g1, &g2, &g3] {
            assert_eq!(
                account.debt(route, RELAY, t0 - 1),
                vec![range(floor, t0 - 1)]
            );
            assert_eq!(account.staged_events(route), 0);
            assert_route_bytes(&account, route, clock.now(), 0);
        }
        assert!(open.is_empty());
        let usage = account.usage(clock.now());
        assert_eq!(usage.attempts, 0);
        assert_eq!(
            usage.event_bytes, expected_batch_bytes,
            "settlement must charge unstaged wire bytes exactly once on a whole-turn staging fault"
        );

        assert_eq!(
            idle(runner.step().await),
            Some(t0 + test_policy().local_failure_backoff_seconds(1))
        );
        clock.advance(test_policy().local_failure_backoff_seconds(1));
        assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
        for route in [&g1, &g2, &g3] {
            assert!(account.debt(route, RELAY, t0 - 1).is_empty());
        }
        assert_eq!(
            account.usage(clock.now()).event_bytes,
            2 * expected_batch_bytes
        );
    }
}

/// A multi-`#h` event held by two groups in the same combined comparison is
/// deduplicated in the shared `local` set so `NegentropyStorageVector::seal()`
/// succeeds and exact `relay_set == cap` narrowing is not bypassed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_multi_h_event_held_by_two_groups_is_deduplicated_in_combined_comparison() {
    let (account, clock, t0) = timed_account();
    let floor = t0 - HOUR;
    let (g1, g2) = (group(1), group(2));

    let shared = Event::new(
        EventId::from_byte_array([0xAA; 32]),
        *PUBKEY,
        Timestamp::from_secs(floor + 10),
        Kind::from(GROUP_MESSAGE_KIND),
        [
            Tag::parse(["h", hex::encode([1u8; 32]).as_str()]).unwrap(),
            Tag::parse(["h", hex::encode([2u8; 32]).as_str()]).unwrap(),
        ],
        "shared",
        Signature::from_byte_array([1; 64]),
    );
    let m1 = event([1; 32], floor + 20);
    let m2 = event([2; 32], floor + 30);

    account.hold(&g1, std::slice::from_ref(&shared));
    account.hold(&g2, std::slice::from_ref(&shared));
    account.rechecked(&g1, RELAY, t0);
    account.rechecked(&g2, RELAY, t0);

    // Relay holds 3 distinct events (`shared`, `m1`, `m2`) with `max_limit = 2`
    // and cuts sets at `cap`: the first combined comparison must narrow on
    // `relay_set == 2` rather than failing on a duplicate local item.
    let relay = ModelRelay::new(RELAY, caps(2, true))
        .with_events(vec![shared.clone(), m1.clone(), m2.clone()])
        .with_group_batching()
        .cutting_sets()
        .checking(&account)
        .build();
    let host = account.live_route_host(&clock, &[&g1, &g2], &relay, floor, t0);
    let (mut runner, _handle) = runner(&host, test_policy());

    run_until_idle(&mut runner, 10).await;
    assert_eq!(named(&relay)[0], vec![1, 2]);
    assert!(
        relay.comparisons().len() >= 2,
        "exact-cap shared set must trigger narrowing"
    );
    assert!(account.debt(&g1, RELAY, t0 - 1).is_empty());
    assert!(account.debt(&g2, RELAY, t0 - 1).is_empty());
    let admitted: BTreeSet<_> = account.admitted().into_iter().map(|(_, id)| id).collect();
    assert_eq!(
        admitted,
        BTreeSet::from([m1.id.to_bytes().to_vec(), m2.id.to_bytes().to_vec()])
    );
    assert!(
        !relay.fetched_ids().contains(&shared.id),
        "held multi-#h event must not be refetched"
    );
}

/// A Welcome-joined route with durable coverage below `welcome_floor` must not
/// treat that pre-Welcome span as locally held when planning combined windows,
/// so it never joins an older peer's window or stages pre-Welcome events.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_welcome_joined_route_does_not_join_an_older_peers_window_below_welcome_floor() {
    for primary_is_joined in [true, false] {
        let (account, clock, t0) = timed_account();
        let oldest = t0 - 3 * HOUR;
        let welcome_floor = t0 - HOUR;
        let (g1, g2) = (group(1), group(2));

        let h1 = event([1; 32], oldest + 10);
        let m1_old = event([1; 32], oldest + 60);
        let h2 = event([2; 32], welcome_floor + 10);
        let m2_post = event([2; 32], welcome_floor + 120);
        let pre_welcome_g2 = event([2; 32], oldest + 120);

        account.hold(&g1, std::slice::from_ref(&h1));
        account.hold(&g2, std::slice::from_ref(&h2));
        account.goal(&g1, oldest);
        account.goal(&g2, oldest);
        account.live_boundary(&g2, RELAY, oldest, welcome_floor - 1);
        if !primary_is_joined {
            // Make g1 owe only a short pre-Welcome sliver so g1 is picked first
            // while g2 owes `[welcome_floor, t0 - 1]`.
            account.live_boundary(&g1, RELAY, oldest + 300, t0 - 1);
        }
        account.rechecked(&g1, RELAY, t0);
        account.rechecked(&g2, RELAY, t0);

        let relay = ModelRelay::new(RELAY, caps(500, true))
            .with_events(vec![
                h1,
                m1_old.clone(),
                h2,
                m2_post.clone(),
                pre_welcome_g2.clone(),
            ])
            .with_group_batching()
            .checking(&account)
            .build();
        let route1 = required(&g1, &[RELAY]);
        let mut route2 = required(&g2, &[RELAY]);
        route2.welcome_floor = Some(welcome_floor);
        let host = TestHost::new(&account, &clock, vec![route1, route2], &[&relay]);
        host.tails.stand(&g1, RELAY, t0);
        host.tails.stand(&g2, RELAY, t0);

        let (mut runner, _handle) = runner(&host, test_policy());
        run_until_idle(&mut runner, 6).await;

        for (window, groups) in relay.comparisons().into_iter().zip(relay.compared_groups()) {
            if window.since < welcome_floor {
                assert!(
                    !groups.contains(&[2; 32]),
                    "welcome-joined g2 must never be compared below welcome_floor ({window:?}, {groups:?})"
                );
            }
        }
        assert!(
            !relay.fetched_ids().contains(&pre_welcome_g2.id),
            "pre-Welcome event for g2 must never be fetched"
        );
        let admitted: BTreeSet<_> = account.admitted().into_iter().map(|(_, id)| id).collect();
        assert_eq!(
            admitted,
            BTreeSet::from([
                m1_old.id.to_bytes().to_vec(),
                m2_post.id.to_bytes().to_vec(),
            ])
        );
        assert!(account.debt(&g1, RELAY, t0 - 1).is_empty());
        assert!(account.debt(&g2, RELAY, t0 - 1).is_empty());
    }
}

/// Neither a fenced/held-frame route nor a retained route past its `goal_until`
/// treats standing live-tail seconds as locally held when planning combined
/// comparison windows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fenced_or_retained_route_does_not_treat_unadmitted_or_past_goal_live_tail_as_held() {
    // 1. Fenced route with buffered held frames: its standing live tail holds
    //    unadmitted frames in the adapter rather than local inventory, so it
    //    must not join a tail-less peer's window inside the live tail.
    {
        let (account, clock, t0) = timed_account();
        let floor = t0 - HOUR;
        let tail_start = t0 - 30;
        let (g1, g2) = (group(1), group(2));

        let h1 = event([1; 32], floor + 10);
        let h2 = event([2; 32], floor + 10);
        let m1_tail = event([1; 32], t0 - 10);
        let m2_owed = event([2; 32], floor + 20);
        let fenced_live_g2 = event([2; 32], t0 - 10);

        account.hold(&g1, std::slice::from_ref(&h1));
        account.hold(&g2, std::slice::from_ref(&h2));
        account.goal(&g1, floor);
        account.goal(&g2, floor);
        account.rechecked(&g1, RELAY, t0);
        account.rechecked(&g2, RELAY, t0);

        let relay = ModelRelay::new(RELAY, caps(500, true))
            .with_events(vec![h1, h2, m1_tail, m2_owed, fenced_live_g2.clone()])
            .with_group_batching()
            .checking(&account)
            .build();
        let host = TestHost::new(
            &account,
            &clock,
            vec![required(&g1, &[RELAY]), required(&g2, &[RELAY])],
            &[&relay],
        );
        // Both routes hold buffered live frames so they batch in the same class,
        // while g1 has no standing live tail and g2's tail starts at `tail_start`.
        host.set_held_frames(BTreeSet::from([g1.clone(), g2.clone()]));
        host.tails.stand(&g2, RELAY, tail_start);

        let (mut runner, _handle) = runner(&host, test_policy());
        run_until_idle(&mut runner, 4).await;

        for (window, groups) in relay.comparisons().into_iter().zip(relay.compared_groups()) {
            if window.until >= tail_start {
                assert!(
                    !groups.contains(&[2; 32]),
                    "fenced g2 must not join a peer window inside its unadmitted live tail ({window:?})"
                );
            }
        }
        assert!(
            !relay.fetched_ids().contains(&fenced_live_g2.id),
            "unadmitted fenced live-tail event must not be refetched"
        );
        assert!(account.debt(&g1, RELAY, t0).is_empty());
        assert!(account.debt(&g2, RELAY, tail_start - 1).is_empty());
    }

    // 2. Retained route with `goal_until < t0`: its standing live tail is
    //    clamped to `checked_until` (`goal_until`), so it never joins a peer's
    //    window past `goal_until`.
    {
        let (account, clock, t0) = timed_account();
        let floor = t0 - HOUR;
        let tail_start = t0 - 40;
        let retained_until = t0 - 20;
        let (g1, g2) = (group(1), group(2));

        let h1 = event([1; 32], floor + 10);
        let h2 = event([2; 32], floor + 10);
        let m1_tail = event([1; 32], t0 - 5);
        let m2_owed = event([2; 32], floor + 20);
        let past_goal_g2 = event([2; 32], t0 - 5);

        account.hold(&g1, std::slice::from_ref(&h1));
        account.hold(&g2, std::slice::from_ref(&h2));
        account.goal(&g1, floor);
        account.goal(&g2, floor);
        account.rechecked(&g1, RELAY, t0);
        account.rechecked(&g2, RELAY, t0);

        let relay = ModelRelay::new(RELAY, caps(500, true))
            .with_events(vec![h1, h2, m1_tail, m2_owed, past_goal_g2.clone()])
            .with_group_batching()
            .checking(&account)
            .build();
        let route1 = required(&g1, &[RELAY]);
        let mut route2 = required(&g2, &[RELAY]);
        route2.goal_until = Some(retained_until);
        let host = TestHost::new(&account, &clock, vec![route1, route2], &[&relay]);
        host.tails.stand(&g2, RELAY, tail_start);

        let (mut runner, _handle) = runner(&host, test_policy());
        run_until_idle(&mut runner, 4).await;

        for (window, groups) in relay.comparisons().into_iter().zip(relay.compared_groups()) {
            if window.until > retained_until {
                assert!(
                    !groups.contains(&[2; 32]),
                    "retained g2 must not join a peer window past goal_until ({window:?})"
                );
            }
        }
        assert!(
            !relay.fetched_ids().contains(&past_goal_g2.id),
            "event past retained route goal_until must not be fetched"
        );
        assert!(account.debt(&g1, RELAY, t0).is_empty());
        assert!(account.debt(&g2, RELAY, tail_start - 1).is_empty());
    }

    // 3. Retained route with `goal_until < t0` and durable `live_boundary`
    //    coverage extending past `goal_until`: both `known` and `covered` are
    //    clamped to `checked_until`, so it neither joins a peer's window past
    //    `goal_until` nor stages/counts late findings past its ceiling.
    {
        let (account, clock, t0) = timed_account();
        let floor = t0 - HOUR;
        let retained_until = t0 - 20;
        let (g1, g2) = (group(1), group(2));

        let h1 = event([1; 32], floor + 10);
        let h2 = event([2; 32], floor + 10);
        let m1_tail = event([1; 32], t0 - 5);
        let m2_owed = event([2; 32], floor + 20);
        let past_goal_g2 = event([2; 32], t0 - 5);

        account.hold(&g1, std::slice::from_ref(&h1));
        account.hold(&g2, std::slice::from_ref(&h2));
        account.goal(&g1, floor);
        account.goal(&g2, floor);
        account.live_boundary(&g2, RELAY, retained_until - 10, t0);
        account.rechecked(&g1, RELAY, t0);
        account.rechecked(&g2, RELAY, t0);

        let relay = ModelRelay::new(RELAY, caps(500, true))
            .with_events(vec![h1, h2, m1_tail, m2_owed, past_goal_g2.clone()])
            .with_group_batching()
            .checking(&account)
            .build();
        let route1 = required(&g1, &[RELAY]);
        let mut route2 = required(&g2, &[RELAY]);
        route2.goal_until = Some(retained_until);
        let host = TestHost::new(&account, &clock, vec![route1, route2], &[&relay]);

        let (mut runner, handle) = runner(&host, test_policy());
        run_until_idle(&mut runner, 4).await;

        for (window, groups) in relay.comparisons().into_iter().zip(relay.compared_groups()) {
            if window.until > retained_until {
                assert!(
                    !groups.contains(&[2; 32]),
                    "retained g2 with durable coverage past goal_until must not join peer window ({window:?})"
                );
            }
        }
        assert!(
            !relay.fetched_ids().contains(&past_goal_g2.id),
            "event past retained route goal_until must not be fetched via durable coverage"
        );
        assert_eq!(handle.late_findings(), 0);
        assert!(account.debt(&g1, RELAY, t0).is_empty());
        assert!(account.debt(&g2, RELAY, retained_until).is_empty());
    }
}

/// An explicit `run_pass` (`sync()`) with 16 chats whose combined differences
/// exceed one shared batch budget does not lock out peers after the first
/// `BudgetSpent` quantum, while staying bounded on huge backlogs so lower
/// classes are never starved or trapped in an infinite loop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_explicit_pass_finishes_sixteen_chats_past_one_batch_budget_without_looping() {
    // 1. 16 chats × 10 missing events = 160 events (> 64-event batch budget):
    //    one explicit `run_pass` completes all 16 chats across multiple shared
    //    batches instead of stopping after a single budget-cut quantum.
    {
        let chats = Chats::missing(16, |_| 10);
        let relay = chats.relay().build();
        let host = chats.host(&relay);
        let mut policy = test_policy();
        policy.staging.group_events = 64;
        policy.admission_per_turn = 64;
        let (mut runner, _handle) = runner(&host, policy);

        let report = runner.run_pass(Duration::from_secs(30)).await;
        assert!(
            report.quanta > 16,
            "pass must continue past the first BudgetSpent batch (got {report:?})"
        );
        chats.assert_done();
        chats.assert_nobody_struck();
    }

    // 2. 16 heavy chats × 200 missing events (3,200 >> 32-event batch budget)
    //    plus a lower-class best-effort relay unit: `run_pass` caps per-unit
    //    batch turns cleanly without looping until exhaustion and still serves
    //    the lower-class relay.
    {
        let chats = Chats::missing(16, |_| 200);
        let relay = chats.relay().build();
        let other = ModelRelay::new(OTHER_RELAY, caps(500, true))
            .with_events(vec![event([1; 32], chats.floor + 100)])
            .build();
        let mut routes: Vec<RunnerRoute> = chats
            .routes
            .iter()
            .map(|route| required(route, &[RELAY]))
            .collect();
        routes[0].best_effort.push(OTHER_RELAY.to_owned());
        let host = TestHost::new(&chats.account, &chats.clock, routes, &[&relay, &other]);
        for route in &chats.routes {
            chats.account.goal(route, chats.floor);
            host.tails.stand(route, RELAY, chats.t0);
        }
        host.tails.stand(&chats.routes[0], OTHER_RELAY, chats.t0);
        chats
            .account
            .rechecked(&chats.routes[0], OTHER_RELAY, chats.t0);

        let mut policy = test_policy();
        policy.staging.group_events = 32;
        policy.admission_per_turn = 64;
        let (mut runner, _handle) = runner(&host, policy);

        let report = runner.run_pass(Duration::from_secs(30)).await;
        assert!(
            report.quanta <= 16 * 16 + 1,
            "explicit pass must stay bounded to at most max_batch_routes turns per heavy unit (got {report:?})"
        );
        assert!(
            chats.owing() > 0,
            "heavy 3,200-event backlog must hit the per-pass bound instead of draining unboundedly"
        );
        assert!(
            other.requests() > 0,
            "lower-class best-effort unit must still be served within the same explicit pass"
        );
    }
}

/// Transport shutdown cutting a combined comparison normalizes the audit end to
/// `Cancelled` (never `Disconnected` or `TimedOut`) and avoids incrementing the
/// relay's unreachable streak.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transport_shutdown_during_combined_comparison_audits_cancelled() {
    let chats = Chats::new(2);
    let relay = chats.relay().build();
    relay.gate.hold_from(0);
    let host = chats.host(&relay);
    let (mut runner, _handle) = runner(&host, test_policy());

    let (outcome, ()) = tokio::join!(async { ran(runner.step().await).outcome }, async {
        wait_until("combined comparison", WAIT, || relay.gate.waiting() == 1).await;
        host.transport_stopping.store(true, Ordering::SeqCst);
        relay.set_reachable(false);
        relay.gate.open();
    });

    assert_eq!(outcome, Outcome::Unanswered);
    assert_eq!(chats.account.health(RELAY).unreachable_streak, 0);
    let audits: BTreeMap<_, _> = host
        .take_audited()
        .into_iter()
        .filter_map(|(_, kind)| match kind {
            AuditEventKind::RecoveryRunnerFetched {
                obligation_id,
                outcome,
                end,
                ..
            } => Some((obligation_id, (outcome, end))),
            _ => None,
        })
        .collect();
    assert_eq!(audits.len(), 2);
    for route in &chats.routes {
        assert_eq!(
            audits[&route_obligation(route)],
            (
                RecoveryRunnerOutcome::Unanswered,
                RecoveryRunnerFetchEnd::Cancelled
            )
        );
    }
}

/// When one route hits a local sink failure (`SinkFailed`) in an earlier
/// combined-comparison window, a healthy sibling whose remaining window was cut
/// short settles as `Advanced` with audit end `Cancelled`, never `SinkFailed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_siblings_sink_failure_does_not_audit_healthy_peers_as_sink_failed() {
    let (account, clock, t0) = timed_account();
    let floor = t0 - HOUR;
    let split = t0 - 120;
    let (g1, g2) = (group(1), group(2));

    let h1 = event([1; 32], floor + 10);
    let h2 = event([2; 32], floor + 10);
    let ev1_early = event([1; 32], floor + 60);
    let ev1_late = event([1; 32], t0 - 60);
    let ev2_early = event([2; 32], floor + 70);

    account.hold(&g1, std::slice::from_ref(&h1));
    account.hold(&g2, std::slice::from_ref(&h2));
    account.goal(&g1, floor);
    account.goal(&g2, floor);
    account.rechecked(&g1, RELAY, t0);
    account.rechecked(&g2, RELAY, t0);

    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(vec![h1, h2, ev1_early, ev1_late, ev2_early.clone()])
        .with_group_batching()
        .checking(&account)
        .build();
    let route1 = required(&g1, &[RELAY]);
    let mut route2 = required(&g2, &[RELAY]);
    // Give g2 a retained goal ending at `split` so Window 1 is `[floor, split]`
    // (`{g1, g2}`) and Window 2 is `[split + 1, t0 - 1]` (`{g1}` only).
    route2.goal_until = Some(split);
    let host = TestHost::new(&account, &clock, vec![route1, route2], &[&relay]);
    host.tails.stand(&g1, RELAY, t0);
    host.tails.stand(&g2, RELAY, t0);
    // Make g2's event in Window 1 unrouted (`SinkStop::Unrouted`) so g2 fails
    // its sink while g1 stages Window 1 cleanly and stops before Window 2.
    host.unrouted
        .lock()
        .unwrap()
        .insert(ev2_early.id.to_bytes().to_vec());

    let (mut runner, _handle) = runner(&host, test_policy());
    ran(runner.step().await);

    assert_eq!(named(&relay), [[1, 2]]);
    assert_eq!(account.debt(&g1, RELAY, t0 - 1), [range(split + 1, t0 - 1)]);
    assert_eq!(account.debt(&g2, RELAY, split), [range(floor, split)]);
    let audits: BTreeMap<_, _> = host
        .take_audited()
        .into_iter()
        .filter_map(|(_, kind)| match kind {
            AuditEventKind::RecoveryRunnerFetched {
                obligation_id,
                outcome,
                end,
                ..
            } => Some((obligation_id, (outcome, end))),
            _ => None,
        })
        .collect();
    assert_eq!(audits.len(), 2);
    assert_eq!(
        audits[&route_obligation(&g1)],
        (
            RecoveryRunnerOutcome::Advanced,
            RecoveryRunnerFetchEnd::Cancelled
        ),
        "healthy sibling cut before its later window must audit Cancelled, not SinkFailed"
    );
    assert_eq!(
        audits[&route_obligation(&g2)],
        (
            RecoveryRunnerOutcome::LocalFailure,
            RecoveryRunnerFetchEnd::SinkFailed
        ),
        "failing route itself must still audit SinkFailed"
    );
}

/// Across an explicit `run_pass`, a unit that already consumed part of its
/// `(group_events, group_bytes)` allowance in a partial `BudgetSpent` combined
/// batch is clamped to its remaining allowance on both solo and subsequent
/// batched retries.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_pass_clamps_solo_and_batch_retries_to_remaining_unit_budget() {
    let padded_event = |tag_byte: u8, at: u64, payload_len: usize| {
        let mut id = [0u8; 32];
        id[0] = tag_byte;
        id[1..9].copy_from_slice(&at.to_be_bytes());
        Event::new(
            EventId::from_byte_array(id),
            *PUBKEY,
            Timestamp::from_secs(at),
            Kind::from(GROUP_MESSAGE_KIND),
            [Tag::parse(["h", hex::encode([tag_byte; 32]).as_str()]).unwrap()],
            "x".repeat(payload_len),
            Signature::from_byte_array([1; 64]),
        )
    };

    // 1. Solo retry event-budget clamp: g2 fetches 40 events in a 4-chat
    //    `BudgetSpent` batch (leaving 24 of 64) and is ejected as heavy; its
    //    solo retry in the same pass stays clamped to the remaining 24 events.
    {
        let (account, clock, t0) = timed_account();
        let floor = t0 - 200;
        let routes: Vec<Route> = (1u8..=4).map(group).collect();
        let mut relay_events = Vec::new();
        for byte in 1u8..=4 {
            let held_start = event([byte; 32], floor);
            let held_end = event([byte; 32], t0 - 1);
            account.hold(
                &routes[usize::from(byte - 1)],
                &[held_start.clone(), held_end.clone()],
            );
            account.rechecked(&routes[usize::from(byte - 1)], RELAY, t0);
            relay_events.push(held_start);
            relay_events.push(held_end);
        }
        for offset in 0..40u64 {
            relay_events.push(event([2; 32], floor + 10 + offset));
        }
        for byte in [1u8, 3, 4] {
            for offset in 0..2u64 {
                relay_events.push(event([byte; 32], floor + 10 + offset));
            }
        }
        for offset in 0..90u64 {
            relay_events.push(event([2; 32], floor + 100 + offset));
        }
        let by_id: BTreeMap<EventId, &Event> = relay_events.iter().map(|ev| (ev.id, ev)).collect();
        let relay = ModelRelay::new(RELAY, caps(500, true))
            .with_events(relay_events.clone())
            .with_group_batching()
            .checking(&account)
            .build();
        let route_refs: Vec<&Route> = routes.iter().collect();
        let host = account.live_route_host(&clock, &route_refs, &relay, floor, t0);
        let mut policy = test_policy();
        policy.staging.group_events = 64;
        policy.admission_per_turn = 128;
        let (mut runner, _handle) = runner(&host, policy);

        runner.run_pass(Duration::from_secs(30)).await;

        assert_eq!(sizes(&relay)[0], 4);
        assert!(
            sizes(&relay).contains(&1),
            "heavy g2 must run solo after ejection ({:?})",
            sizes(&relay)
        );
        let g2_fetched = relay
            .fetched_ids()
            .into_iter()
            .filter(|id| group_tag(by_id[id]) == Some(vec![2; 32]))
            .count();
        assert!(
            g2_fetched > 40,
            "solo retry must consume remaining allowance past the first 40 events (got {g2_fetched})"
        );
        assert!(
            g2_fetched <= 64,
            "solo retry must not exceed per-unit group_events=64 across the pass (got {g2_fetched})"
        );
        for byte in [1u8, 3, 4] {
            assert!(
                account
                    .debt(&routes[usize::from(byte - 1)], RELAY, t0 - 1)
                    .is_empty()
            );
        }
    }

    // 2. Solo retry byte-budget clamp: g2 fetches 30 padded events across a
    //    shared 50-event byte budget (leaving 20 events' worth of bytes) and
    //    is ejected as heavy; its solo retry stays clamped to the remaining
    //    byte allowance instead of receiving a fresh full `group_bytes`.
    {
        let (account, clock, t0) = timed_account();
        let floor = t0 - 200;
        let split = floor + 49;
        let routes: Vec<Route> = (1u8..=4).map(group).collect();
        let sample = padded_event(2, floor + 10, 1_000);
        let ev_bytes = sample.as_json().len() as u64;
        let mut relay_events = Vec::new();
        for byte in 1u8..=4 {
            let held_start = event([byte; 32], floor);
            let held_end = event([byte; 32], t0 - 1);
            account.hold(
                &routes[usize::from(byte - 1)],
                &[held_start.clone(), held_end.clone()],
            );
            account.goal(&routes[usize::from(byte - 1)], floor);
            account.rechecked(&routes[usize::from(byte - 1)], RELAY, t0);
            relay_events.push(held_start);
            relay_events.push(held_end);
        }
        for offset in 0..30u64 {
            relay_events.push(padded_event(2, floor + 10 + offset, 1_000));
        }
        for byte in [1u8, 3, 4] {
            for offset in 0..6u64 {
                relay_events.push(padded_event(byte, floor + 10 + offset, 1_000));
            }
        }
        for offset in 0..60u64 {
            relay_events.push(padded_event(2, floor + 100 + offset, 1_000));
        }
        let by_id: BTreeMap<EventId, &Event> = relay_events.iter().map(|ev| (ev.id, ev)).collect();
        let relay = ModelRelay::new(RELAY, caps(10, true))
            .with_events(relay_events.clone())
            .with_group_batching()
            .checking(&account)
            .build();
        let runner_routes: Vec<RunnerRoute> = routes
            .iter()
            .enumerate()
            .map(|(idx, route)| {
                let mut r = required(route, &[RELAY]);
                if idx != 1 {
                    r.goal_until = Some(split);
                }
                r
            })
            .collect();
        let host = TestHost::new(&account, &clock, runner_routes, &[&relay]);
        for route in &routes {
            host.tails.stand(route, RELAY, t0);
        }
        let mut policy = test_policy();
        policy.staging.group_events = 2_048;
        policy.staging.group_bytes = 50 * ev_bytes;
        policy.admission_per_turn = 128;
        let (mut runner, _handle) = runner(&host, policy);

        runner.run_pass(Duration::from_secs(30)).await;

        assert!(
            sizes(&relay).contains(&1),
            "heavy g2 must run solo compare after byte-budget ejection ({:?})",
            sizes(&relay)
        );
        let g2_fetched_bytes: u64 = relay
            .fetched_ids()
            .into_iter()
            .filter(|id| group_tag(by_id[id]) == Some(vec![2; 32]))
            .map(|id| by_id[&id].as_json().len() as u64)
            .sum();
        assert!(
            g2_fetched_bytes > 30 * ev_bytes,
            "solo retry must consume remaining byte allowance past 30 events (got {g2_fetched_bytes})"
        );
        assert!(
            g2_fetched_bytes <= policy.staging.group_bytes,
            "solo retry must stay within group_bytes={} (got {g2_fetched_bytes})",
            policy.staging.group_bytes
        );
    }

    // 3. Subsequent combined-batch clamp: 4 balanced chats each owing 100
    //    events share retries under `group_events = 64` and no chat exceeds 64
    //    fetched events across the explicit pass.
    {
        let (account, clock, t0) = timed_account();
        let floor = t0 - 200;
        let routes: Vec<Route> = (1u8..=4).map(group).collect();
        let mut relay_events = Vec::new();
        for byte in 1u8..=4 {
            let held_start = event([byte; 32], floor);
            let held_end = event([byte; 32], t0 - 1);
            account.hold(
                &routes[usize::from(byte - 1)],
                &[held_start.clone(), held_end.clone()],
            );
            account.rechecked(&routes[usize::from(byte - 1)], RELAY, t0);
            relay_events.push(held_start);
            relay_events.push(held_end);
            for offset in 0..10u64 {
                relay_events.push(event([byte; 32], floor + 10 + offset));
            }
            for offset in 0..90u64 {
                relay_events.push(event([byte; 32], floor + 100 + offset));
            }
        }
        let by_id: BTreeMap<EventId, &Event> = relay_events.iter().map(|ev| (ev.id, ev)).collect();
        let relay = ModelRelay::new(RELAY, caps(500, true))
            .with_events(relay_events.clone())
            .with_group_batching()
            .checking(&account)
            .build();
        let route_refs: Vec<&Route> = routes.iter().collect();
        let host = account.live_route_host(&clock, &route_refs, &relay, floor, t0);
        let mut policy = test_policy();
        policy.staging.group_events = 64;
        policy.admission_per_turn = 128;
        let (mut runner, _handle) = runner(&host, policy);

        runner.run_pass(Duration::from_secs(30)).await;

        assert!(
            sizes(&relay).iter().filter(|&&size| size == 4).count() >= 3,
            "balanced chats must keep comparing in 4-chat batches ({:?})",
            sizes(&relay)
        );
        let fetched = relay.fetched_ids();
        for byte in 1u8..=4 {
            let count = fetched
                .iter()
                .filter(|id| group_tag(by_id[id]) == Some(vec![byte; 32]))
                .count();
            assert!(
                count > 10,
                "chat {byte} must advance across multiple batches (got {count})"
            );
            assert!(
                count <= 64,
                "chat {byte} must not exceed group_events=64 across batched retries (got {count})"
            );
        }
    }
}

/// Across an explicit `run_pass`, a combined retry that spends a chat's
/// remaining allowance fetching part of a dense second without certifying
/// coverage (settling `Unanswered` with attempt refunded) still debits that
/// spend and defers solo fallback once the chat's allowance is exhausted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_pass_debits_uncertified_budget_spent_batch_and_preserves_attempt_refund() {
    let dense_event = |tag_byte: u8, at: u64, seq: u16| {
        let mut id = [0u8; 32];
        id[0] = tag_byte;
        id[1..9].copy_from_slice(&at.to_be_bytes());
        id[9..11].copy_from_slice(&seq.to_be_bytes());
        Event::new(
            EventId::from_byte_array(id),
            *PUBKEY,
            Timestamp::from_secs(at),
            Kind::from(GROUP_MESSAGE_KIND),
            [Tag::parse(["h", hex::encode([tag_byte; 32]).as_str()]).unwrap()],
            "",
            Signature::from_byte_array([1; 64]),
        )
    };

    let (account, clock, t0) = timed_account();
    let floor = t0 - 200;
    // Early window [floor, floor + 87] (the first proportional narrow of
    // [floor, floor + 199] with 72 missing events and cap=32) holds 16 events
    // for g1 and 16 for g2 (32 total = group_events). Batch 1 certifies
    // [floor, floor + 87] and stops on BudgetSpent with neither group reaching
    // heavy_threshold(32, 2)=17, leaving each with 16 remaining events. Batch 2
    // starts right at `dense_sec = floor + 88`, where 40 events for g1 exceed
    // its 16-event allowance, so Batch 2 fetches 16 uncertified events and
    // settles `Unanswered` (refunded).
    let dense_sec = floor + 88;
    let routes: Vec<Route> = (1u8..=2).map(group).collect();
    let mut relay_events = Vec::new();
    for byte in 1u8..=2 {
        let held_start = event([byte; 32], floor);
        let held_end = event([byte; 32], t0 - 1);
        account.hold(
            &routes[usize::from(byte - 1)],
            &[held_start.clone(), held_end.clone()],
        );
        account.rechecked(&routes[usize::from(byte - 1)], RELAY, t0);
        relay_events.push(held_start);
        relay_events.push(held_end);
    }
    for offset in 1..=16u64 {
        relay_events.push(event([1; 32], floor + offset));
        relay_events.push(event([2; 32], floor + offset));
    }
    // Dense single second hit in Batch 2: 40 events for g1 at `dense_sec` >
    // remaining 16-event allowance, so Batch 2 fetches 16 uncertified events
    // and settles `Unanswered` (attempt refunded).
    for seq in 0..40u16 {
        relay_events.push(dense_event(1, dense_sec, seq));
    }
    let by_id: BTreeMap<EventId, &Event> = relay_events.iter().map(|ev| (ev.id, ev)).collect();
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(relay_events.clone())
        .with_group_batching()
        .checking(&account)
        .build();
    let route_refs: Vec<&Route> = routes.iter().collect();
    let host = account.live_route_host(&clock, &route_refs, &relay, floor, t0);
    let mut policy = test_policy();
    policy.staging.group_events = 32;
    policy.admission_per_turn = 128;
    let (mut runner, _handle) = runner(&host, policy);

    runner.run_pass(Duration::from_secs(30)).await;

    let g1_fetched = relay
        .fetched_ids()
        .into_iter()
        .filter(|id| group_tag(by_id[id]) == Some(vec![1; 32]))
        .count();
    assert_eq!(
        g1_fetched, 32,
        "uncertified Batch 2 spend must be debited so g1 defers solo fallback at group_events=32 (got {g1_fetched})"
    );
    assert!(
        account.debt(&routes[1], RELAY, t0 - 1).is_empty(),
        "g2 must finish cleanly in the same pass"
    );
    // Early batches settle `Advanced`; the final batch hits `dense_sec`, spends
    // g1's remaining allowance without certifying the second, settles
    // `Unanswered` (attempt refunded), and defers solo fallback.
    let all_audits: Vec<_> = host
        .take_audited()
        .into_iter()
        .filter_map(|(_, kind)| match kind {
            AuditEventKind::RecoveryRunnerFetched {
                obligation_id,
                outcome,
                ..
            } => Some((obligation_id, outcome)),
            _ => None,
        })
        .collect();
    let g1_audits: Vec<_> = all_audits
        .iter()
        .filter_map(|(id, outcome)| (*id == route_obligation(&routes[0])).then_some(*outcome))
        .collect();
    assert!(
        g1_audits.len() >= 2,
        "g1 must prove early history and then hit the dense second: {g1_audits:?}"
    );
    assert!(
        g1_audits[..g1_audits.len() - 1]
            .iter()
            .all(|&o| o == RecoveryRunnerOutcome::Advanced),
        "all earlier batches for g1 must settle Advanced: {g1_audits:?}"
    );
    assert_eq!(
        g1_audits.last(),
        Some(&RecoveryRunnerOutcome::Unanswered),
        "final uncertified dense-second batch for g1 must settle Unanswered and defer solo fallback: {g1_audits:?}"
    );
    let non_unanswered = all_audits
        .iter()
        .filter(|(_, outcome)| *outcome != RecoveryRunnerOutcome::Unanswered)
        .count() as u64;
    let unanswered = all_audits
        .iter()
        .filter(|(_, outcome)| *outcome == RecoveryRunnerOutcome::Unanswered)
        .count();
    assert!(
        unanswered >= 1,
        "must record at least one Unanswered batch audit"
    );
    assert_eq!(
        account.usage(clock.now()).attempts,
        non_unanswered,
        "attempt refund for uncertified BudgetSpent batch replies must be preserved"
    );
}

/// Across an explicit `run_pass`, a chat ejected from a `BudgetSpent` combined
/// comparison that falls back to a solo sweep (`plan.compare == None` ->
/// `quantum::run`) because it holds no local events in its remaining owed
/// ranges still respects its remaining `(group_events, group_bytes)` allowance.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_pass_solo_sweep_fallback_respects_remaining_unit_budget() {
    let padded_event = |tag_byte: u8, at: u64, payload_len: usize| {
        let mut id = [0u8; 32];
        id[0] = tag_byte;
        id[1..9].copy_from_slice(&at.to_be_bytes());
        Event::new(
            EventId::from_byte_array(id),
            *PUBKEY,
            Timestamp::from_secs(at),
            Kind::from(GROUP_MESSAGE_KIND),
            [Tag::parse(["h", hex::encode([tag_byte; 32]).as_str()]).unwrap()],
            "x".repeat(payload_len),
            Signature::from_byte_array([1; 64]),
        )
    };

    // 1. Event-budget clamp on solo sweep fallback: g2 holds only `floor` (not
    //    `t0 - 1`), fetches 40 of 64 events in Batch 1 and is ejected as heavy,
    //    leaving 24 events. Its solo retry owes `[floor + 50, t0 - 1]` with no
    //    local items there, so it falls back to `quantum::run` and stays
    //    clamped to its remaining 24 events without falsely proving the
    //    truncated 90-event range.
    {
        let (account, clock, t0) = timed_account();
        let floor = t0 - 200;
        let routes: Vec<Route> = (1u8..=4).map(group).collect();
        let mut relay_events = Vec::new();
        for byte in 1u8..=4 {
            let held_start = event([byte; 32], floor);
            relay_events.push(held_start.clone());
            if byte == 2 {
                // Only `floor` is held for g2 so once Batch 1 covers the early
                // window, g2's solo retry has no local items in its remaining
                // owed range and falls back to a solo sweep (`quantum::run`).
                account.hold(&routes[usize::from(byte - 1)], &[held_start]);
            } else {
                let held_end = event([byte; 32], t0 - 1);
                account.hold(
                    &routes[usize::from(byte - 1)],
                    &[held_start, held_end.clone()],
                );
                relay_events.push(held_end);
            }
            account.rechecked(&routes[usize::from(byte - 1)], RELAY, t0);
        }
        for offset in 0..40u64 {
            relay_events.push(event([2; 32], floor + 10 + offset));
        }
        for byte in [1u8, 3, 4] {
            for offset in 0..2u64 {
                relay_events.push(event([byte; 32], floor + 10 + offset));
            }
        }
        for offset in 0..90u64 {
            relay_events.push(event([2; 32], floor + 100 + offset));
        }
        let relay = ModelRelay::new(RELAY, caps(500, true))
            .with_events(relay_events)
            .with_group_batching()
            .checking(&account)
            .build();
        let route_refs: Vec<&Route> = routes.iter().collect();
        let host = account.live_route_host(&clock, &route_refs, &relay, floor, t0);
        let mut policy = test_policy();
        policy.staging.group_events = 64;
        policy.admission_per_turn = 128;
        let (mut runner, _handle) = runner(&host, policy);

        runner.run_pass(Duration::from_secs(30)).await;

        let sweep_queries: Vec<SliceQuery> = relay
            .queries()
            .into_iter()
            .filter(|q| {
                q.route
                    == SweepRoute::Group {
                        nostr_group_id: [2; 32],
                    }
            })
            .collect();
        assert!(
            !sweep_queries.is_empty(),
            "ejected g2 with no remaining local items must fall back to solo sweep"
        );
        assert!(
            sweep_queries
                .iter()
                .all(|q| q.limit.is_some_and(|limit| limit <= 24)),
            "solo sweep fallback must clamp slice limit to remaining allowance (got {sweep_queries:?})"
        );
        let g2_obligation = route_obligation(&routes[1]);
        let g2_events_fetched: u64 = host
            .take_audited()
            .into_iter()
            .filter_map(|(_, kind)| match kind {
                AuditEventKind::RecoveryRunnerFetched {
                    obligation_id,
                    events_fetched,
                    ..
                } if obligation_id == g2_obligation => Some(events_fetched),
                _ => None,
            })
            .sum();
        assert!(
            g2_events_fetched > 40 && g2_events_fetched <= 64,
            "solo sweep fallback must respect remaining group_events=64 (got {g2_events_fetched})"
        );
        assert!(
            !account.debt(&routes[1], RELAY, t0 - 1).is_empty(),
            "limit-clamped solo sweep reply must never falsely certify the 90-event range"
        );
    }

    // 2. Byte-budget clamp on solo sweep fallback: Window 1 brings 32 padded
    //    events for g2 and 18 for g1/g3/g4 (50 total == `group_bytes`), so
    //    Batch 1 stops on `BudgetSpent` before Window 2 (leaving g2 with zero
    //    local items in `[floor + 50, t0 - 1]` and 18 events' worth of bytes
    //    remaining). Ejected g2 falls back to solo sweep over 60 padded events
    //    with relay cap 10 and stops once its remaining byte allowance is spent.
    {
        let (account, clock, t0) = timed_account();
        let floor = t0 - 200;
        let split = floor + 49;
        let routes: Vec<Route> = (1u8..=4).map(group).collect();
        let sample = padded_event(2, floor + 10, 1_000);
        let ev_bytes = sample.as_json().len() as u64;
        let mut relay_events = Vec::new();
        for byte in 1u8..=4 {
            let held_start = event([byte; 32], floor);
            relay_events.push(held_start.clone());
            if byte == 2 {
                account.hold(&routes[usize::from(byte - 1)], &[held_start]);
            } else {
                let held_end = event([byte; 32], t0 - 1);
                account.hold(
                    &routes[usize::from(byte - 1)],
                    &[held_start, held_end.clone()],
                );
                relay_events.push(held_end);
            }
            account.goal(&routes[usize::from(byte - 1)], floor);
            account.rechecked(&routes[usize::from(byte - 1)], RELAY, t0);
        }
        for offset in 0..32u64 {
            relay_events.push(padded_event(2, floor + 10 + offset, 1_000));
        }
        for byte in [1u8, 3, 4] {
            for offset in 0..6u64 {
                relay_events.push(padded_event(byte, floor + 10 + offset, 1_000));
            }
        }
        for offset in 0..60u64 {
            relay_events.push(padded_event(2, floor + 100 + offset, 1_000));
        }
        let relay = ModelRelay::new(RELAY, caps(10, true))
            .with_events(relay_events)
            .with_group_batching()
            .checking(&account)
            .build();
        let runner_routes: Vec<RunnerRoute> = routes
            .iter()
            .enumerate()
            .map(|(idx, route)| {
                let mut r = required(route, &[RELAY]);
                if idx != 1 {
                    r.goal_until = Some(split);
                }
                r
            })
            .collect();
        let host = TestHost::new(&account, &clock, runner_routes, &[&relay]);
        for route in &routes {
            host.tails.stand(route, RELAY, t0);
        }
        let mut policy = test_policy();
        policy.staging.group_events = 2_048;
        policy.staging.group_bytes = 50 * ev_bytes;
        policy.admission_per_turn = 128;
        let (mut runner, _handle) = runner(&host, policy);

        runner.run_pass(Duration::from_secs(30)).await;

        let sweep_queries: Vec<SliceQuery> = relay
            .queries()
            .into_iter()
            .filter(|q| {
                q.route
                    == SweepRoute::Group {
                        nostr_group_id: [2; 32],
                    }
            })
            .collect();
        assert!(
            !sweep_queries.is_empty(),
            "ejected g2 must fall back to solo sweep under byte budget"
        );
        let g2_obligation = route_obligation(&routes[1]);
        let g2_events_fetched: u64 = host
            .take_audited()
            .into_iter()
            .filter_map(|(_, kind)| match kind {
                AuditEventKind::RecoveryRunnerFetched {
                    obligation_id,
                    events_fetched,
                    ..
                } if obligation_id == g2_obligation => Some(events_fetched),
                _ => None,
            })
            .sum();
        assert!(
            g2_events_fetched > 32,
            "solo sweep fallback must use remaining byte allowance past 32 events (got {g2_events_fetched})"
        );
        // Stops on the slice that crosses the remaining 18-event byte allowance
        // (far below all 32 + 60 = 92 events).
        assert!(
            g2_events_fetched <= 65,
            "solo sweep fallback must stop once remaining group_bytes is spent (got {g2_events_fetched} vs 92)"
        );
    }
}

/// A nearly-spent peer (remaining allowance below an even share of the policy
/// limit) must not be attached to a fresh primary, must not shrink a fresh
/// primary's batch below an even share, and must not cause a clamped retry cap
/// to collapse `heavy_threshold` and falsely suppress a fresh primary for 10
/// minutes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nearly_spent_peer_does_not_shrink_fresh_primary_batch_or_suppress_it() {
    // 1. Direct explicit-pass peer selection: exclude a nearly-spent peer
    //    (8 of 64 events remaining) from fresh primaries while keeping balanced
    //    and equally low-budget peers batchable.
    {
        let chats = Chats::new(3);
        let relay = chats.relay().build();
        let host = chats.host(&relay);
        let mut policy = test_policy();
        policy.staging.group_events = 64;
        policy.max_quiet_sweep_batch_routes = 16;

        let surveyed = host.survey(policy).await;
        let mut memory = select::Memory::default();
        memory.record_batch_budget(unit_key(&chats.routes[0], RELAY), 56, 560, &policy);
        let PickMany::Units { units, .. } = select::pick_many(
            surveyed,
            &mut memory,
            &PriorityHints::default(),
            chats.clock.now(),
            false,
            &BTreeSet::new(),
            &BTreeSet::new(),
            1,
            &policy,
        ) else {
            panic!("expected eligible units");
        };
        assert_eq!(units.len(), 1);
        let work = &units[0];
        assert_ne!(
            work.primary.key.route, chats.routes[0],
            "fresh 0-turn chat must be selected ahead of nearly-spent chat"
        );
        assert_eq!(
            work.batch_peers.len(),
            1,
            "fresh primary must batch with the other fresh chat only"
        );
        assert!(
            work.batch_peers
                .iter()
                .all(|peer| peer.key.route != chats.routes[0]),
            "nearly-spent peer (8/64 remaining) must not be attached to a fresh primary"
        );

        // Two similarly nearly-spent peers with no fresh primary can still batch.
        let surveyed = host.survey(policy).await;
        let mut low_memory = select::Memory::default();
        low_memory.mark_served(unit_key(&chats.routes[2], RELAY));
        low_memory.record_batch_budget(unit_key(&chats.routes[0], RELAY), 55, 550, &policy);
        low_memory.record_batch_budget(unit_key(&chats.routes[1], RELAY), 56, 560, &policy);
        let PickMany::Units { units, .. } = select::pick_many(
            surveyed,
            &mut low_memory,
            &PriorityHints::default(),
            chats.clock.now(),
            false,
            &BTreeSet::new(),
            &BTreeSet::new(),
            1,
            &policy,
        ) else {
            panic!("expected low-budget peers");
        };
        assert_eq!(
            units[0].batch_peers.len(),
            1,
            "similarly low-budget peers should still batch together on their own turn"
        );
    }

    // 2. End-to-end explicit-pass steps: g1 spends 56 of 64 events across two
    //    clamped batches (leaving 8 events without being falsely suppressed
    //    under the unclamped heavy_threshold), then a fresh primary g4 enters
    //    the pass. g4 runs without nearly-spent g1, is not shrunk to 8 events,
    //    and is not suppressed for 10 minutes.
    {
        let (account, clock, t0) = timed_account();
        let floor = t0 - 300;
        let routes: Vec<Route> = (1u8..=4).map(group).collect();
        let mut relay_events = Vec::new();
        for byte in 1u8..=4 {
            let held_start = event([byte; 32], floor);
            let held_end = event([byte; 32], t0 - 1);
            account.hold(
                &routes[usize::from(byte - 1)],
                &[held_start.clone(), held_end.clone()],
            );
            account.rechecked(&routes[usize::from(byte - 1)], RELAY, t0);
            relay_events.push(held_start);
            relay_events.push(held_end);
        }
        let mut admitted_early: [Vec<Event>; 3] = Default::default();
        // Wave 1 (Batch 1, cap=64, proportional narrow to [floor, floor + 86]):
        // g1=28, g2=28, g3=8 (total 64 -> BudgetSpent, nobody crosses
        // heavy_threshold(64, 3)=33).
        for offset in 1..=28u64 {
            let e1 = event([1; 32], floor + offset);
            let e2 = event([2; 32], floor + offset);
            admitted_early[0].push(e1.clone());
            admitted_early[1].push(e2.clone());
            relay_events.push(e1);
            relay_events.push(e2);
        }
        for offset in 1..=8u64 {
            let e3 = event([3; 32], floor + offset);
            admitted_early[2].push(e3.clone());
            relay_events.push(e3);
        }
        // Wave 2 (Batch 2, cap=min(36,36,56)=36, proportional narrow to
        // [floor + 87, floor + 135]): g1=28, g2=8 (total 36 -> BudgetSpent;
        // under unclamped heavy_threshold(64, 3)=33 neither g1 nor g2 is
        // falsely suppressed; g1 now has 8 events left, g2 has 28 left).
        for offset in 0..28u64 {
            let e1 = event([1; 32], floor + 100 + offset);
            admitted_early[0].push(e1.clone());
            relay_events.push(e1);
        }
        for offset in 0..8u64 {
            let e2 = event([2; 32], floor + 100 + offset);
            admitted_early[1].push(e2.clone());
            relay_events.push(e2);
        }
        // Wave 3 (remaining debt past floor + 199 so g1..g3 stay eligible).
        for byte in 1u8..=3 {
            for offset in 0..40u64 {
                relay_events.push(event([byte; 32], floor + 200 + offset));
            }
        }
        // Fresh primary g4 owes 20 events in [floor + 10, floor + 29] plus
        // 40 more at floor + 200..floor + 239 so Step 3 certifies 20 events
        // under cap=min(64,28,56)=28 without shrinking to 8 or suppressing g4.
        for offset in 0..20u64 {
            relay_events.push(event([4; 32], floor + 10 + offset));
        }
        for offset in 0..40u64 {
            relay_events.push(event([4; 32], floor + 200 + offset));
        }
        let relay = ModelRelay::new(RELAY, caps(500, true))
            .with_events(relay_events)
            .with_group_batching()
            .checking(&account)
            .build();
        let initial_routes: Vec<&Route> = routes[..3].iter().collect();
        let host = account.live_route_host(&clock, &initial_routes, &relay, floor, t0);
        let mut policy = test_policy();
        policy.staging.group_events = 64;
        policy.admission_per_turn = 128;
        let (mut runner, _handle) = runner(&host, policy);
        let bound = PassBound::within(Duration::from_secs(30));

        // Step 1 & Step 2 drive g1 down to 8 remaining events.
        assert!(matches!(
            runner.step_within(Some(&bound), false).await,
            Step::Ran(_)
        ));
        assert!(matches!(
            runner.step_within(Some(&bound), false).await,
            Step::Ran(_)
        ));
        assert_eq!(
            runner
                .memory
                .remaining_batch_budget(&unit_key(&routes[0], RELAY), &policy)
                .map(|(events, _)| events),
            Some(8),
            "g1 must have 8 events remaining after two balanced batches"
        );
        assert!(
            runner
                .memory
                .batch_allowed(&unit_key(&routes[0], RELAY), clock.now()),
            "clamped Batch 2 (cap=36) must not falsely suppress g1 under unclamped heavy_threshold(64, 3)=33"
        );

        // Mirror production `AccountRunnerHost::admit_staged` persisting
        // admitted deliveries to `transport_reconciliation_inventory` before
        // staged rows are cleared (`TestHost::admit_staged` only records
        // `seen_events`), so Step 3's merged `[floor, floor + 299]` window
        // knows g2 and g3 already hold their covered Wave 1 & Wave 2 events.
        for (idx, events) in admitted_early.iter().enumerate() {
            account.hold(&routes[idx], events);
        }

        // Fresh primary g4 enters the pass; Step 3 must NOT attach nearly-spent
        // g1, must NOT shrink g4's batch to 8, and must NOT suppress g4.
        account.goal(&routes[3], floor);
        host.routes
            .lock()
            .unwrap()
            .push(required(&routes[3], &[RELAY]));
        host.tails.stand(&routes[3], RELAY, t0);
        let before_batches = named(&relay).len();
        assert!(matches!(
            runner.step_within(Some(&bound), false).await,
            Step::Ran(_)
        ));
        let step3_batches = &named(&relay)[before_batches..];
        assert!(
            step3_batches.iter().all(|groups| groups.contains(&4)),
            "fresh primary g4 must lead Step 3: {step3_batches:?}"
        );
        assert!(
            step3_batches.iter().all(|groups| !groups.contains(&1)),
            "nearly-spent peer g1 (8/64 remaining) must not join fresh primary g4's batch: {step3_batches:?}"
        );
        assert!(
            runner
                .memory
                .batch_allowed(&unit_key(&routes[3], RELAY), clock.now()),
            "fresh primary g4 must not be falsely suppressed for 10 minutes"
        );
        let g4_obligation = route_obligation(&routes[3]);
        let g4_step3_events: u64 = host
            .take_audited()
            .into_iter()
            .filter_map(|(_, kind)| match kind {
                AuditEventKind::RecoveryRunnerFetched {
                    obligation_id,
                    events_fetched,
                    ..
                } if obligation_id == g4_obligation => Some(events_fetched),
                _ => None,
            })
            .sum();
        assert!(
            g4_step3_events >= 20,
            "fresh primary g4's batch must not be shrunk to 8 events (got {g4_step3_events})"
        );
    }

    // 3. Hourly attempt limit trimming an 8-candidate proposed batch to 2
    //    members: an overlapping peer with 8/64 events left passes `pick_many`
    //    for 8 candidates (`64 / 8 == 8`) and is sorted first in `batch_peers`,
    //    but `begin_batch` must re-check the even-share rule against the
    //    trimmed 2-chat batch (`64 / 2 == 32`) before charging attempts,
    //    excluding the 8/64 peer without charging it an attempt and letting
    //    the 2-chat batch run with a fresh peer and a >=32-event cap.
    {
        let (account, clock, t0) = timed_account();
        let floor = t0 - 300;
        let routes: Vec<Route> = (1u8..=8).map(group).collect();
        let mut relay_events = Vec::new();

        // g1 (fresh primary) owes `[floor, floor + 49]` and `[floor + 150, floor + 199]`
        // (100 owed seconds < g3..=g8's 150, so `pick_many` chooses g1 as primary),
        // holding 20 missing events in `[floor, floor + 49]`.
        let g1_held = [
            event([1; 32], floor),
            event([1; 32], floor + 49),
            event([1; 32], floor + 150),
            event([1; 32], floor + 199),
        ];
        account.hold(&routes[0], &g1_held);
        relay_events.extend(g1_held);
        account.goal(&routes[0], floor);
        account.swept(&routes[0], RELAY, &[], floor + 50, floor + 149);
        account.swept(&routes[0], RELAY, &[], floor + 200, t0 - 1);
        account.rechecked(&routes[0], RELAY, t0);
        for offset in 0..20u64 {
            relay_events.push(event([1; 32], floor + 10 + offset));
        }

        // g2 (nearly-spent overlapping peer, 8/64 remaining) owes `[floor, floor + 49]`,
        // overlapping g1's first range so `pick_many` sorts g2 first ahead of g3..=g8.
        let g2_held = [event([2; 32], floor), event([2; 32], floor + 49)];
        account.hold(&routes[1], &g2_held);
        relay_events.extend(g2_held);
        account.goal(&routes[1], floor);
        account.swept(&routes[1], RELAY, &[], floor + 50, t0 - 1);
        account.rechecked(&routes[1], RELAY, t0);
        for offset in 0..2u64 {
            relay_events.push(event([2; 32], floor + 10 + offset));
        }

        // g3..=g8 (6 fresh peers) owe `[floor + 150, t0 - 1]` (150 owed seconds),
        // non-overlapping with g1's first range `[floor, floor + 49]` so g2 sorts
        // first in `pick_many`, while still joining g1's second window.
        for byte in 3u8..=8 {
            let route = &routes[usize::from(byte - 1)];
            let held = [event([byte; 32], floor + 150), event([byte; 32], t0 - 1)];
            account.hold(route, &held);
            relay_events.extend(held);
            account.goal(route, floor + 150);
            account.rechecked(route, RELAY, t0);
            for offset in 0..2u64 {
                relay_events.push(event([byte; 32], floor + 160 + offset));
            }
        }

        let relay = ModelRelay::new(RELAY, caps(500, true))
            .with_events(relay_events)
            .with_group_batching()
            .checking(&account)
            .build();
        let runner_routes: Vec<RunnerRoute> = routes
            .iter()
            .map(|route| required(route, &[RELAY]))
            .collect();
        let host = TestHost::new(&account, &clock, runner_routes, &[&relay]);
        for route in &routes {
            host.tails.stand(route, RELAY, t0);
        }
        let mut policy = test_policy();
        policy.staging.group_events = 64;
        policy.max_quiet_sweep_batch_routes = 16;
        policy.unit.max_attempts_per_hour = 2;

        // First verify `pick_many` itself proposes all 8 candidates with g2
        // (8/64 remaining) sorted first because its first range overlaps g1.
        let surveyed = host.survey(policy).await;
        let mut probe_memory = select::Memory::default();
        probe_memory.record_batch_budget(unit_key(&routes[1], RELAY), 56, 560, &policy);
        let PickMany::Units { units, .. } = select::pick_many(
            surveyed,
            &mut probe_memory,
            &PriorityHints::default(),
            clock.now(),
            false,
            &BTreeSet::new(),
            &BTreeSet::new(),
            1,
            &policy,
        ) else {
            panic!("expected eligible units");
        };
        assert_eq!(units[0].primary.key.route, routes[0]);
        assert_eq!(
            units[0].batch_peers.len(),
            7,
            "8-candidate proposal must include g2 under 64/8 == 8"
        );
        assert_eq!(
            units[0].batch_peers[0].key.route, routes[1],
            "overlapping peer g2 must sort first in the proposed batch"
        );

        // Now run the step with only 2 hourly attempts available: `begin_batch`
        // trims the 8-candidate proposal to 2 members, must exclude g2 (8 < 32)
        // without charging it an attempt, and must run g1 with a fresh peer at
        // full cap (>= 32 events).
        let (mut runner, _handle) = runner(&host, policy);
        runner
            .memory
            .record_batch_budget(unit_key(&routes[1], RELAY), 56, 560, &policy);
        let bound = PassBound::within(Duration::from_secs(30));
        assert!(matches!(
            runner.step_within(Some(&bound), false).await,
            Step::Ran(_)
        ));
        let batches = named(&relay);
        assert!(
            !batches.is_empty() && batches.iter().all(|groups| !groups.contains(&2)),
            "trimmed 2-chat batch must exclude 8/64 peer g2: {batches:?}"
        );
        assert!(
            batches.iter().any(|groups| groups == &[1, 3]),
            "trimmed 2-chat batch must admit fresh peer g3 alongside g1: {batches:?}"
        );
        assert_eq!(
            account.usage(clock.now()).attempts,
            2,
            "only the 2 admitted chats (g1 and g3) may be charged hourly attempts"
        );
        assert_eq!(
            account.debt(&routes[1], RELAY, t0 - 1),
            [range(floor, floor + 49)],
            "excluded peer g2 must keep its debt untouched for its own turn"
        );
        let g1_obligation = route_obligation(&routes[0]);
        let g1_events: u64 = host
            .take_audited()
            .into_iter()
            .filter_map(|(_, kind)| match kind {
                AuditEventKind::RecoveryRunnerFetched {
                    obligation_id,
                    events_fetched,
                    ..
                } if obligation_id == g1_obligation => Some(events_fetched),
                _ => None,
            })
            .sum();
        assert_eq!(
            g1_events, 20,
            "trimmed 2-chat batch must fetch all 20 of g1's events instead of shrinking to 8"
        );
        assert!(
            runner
                .memory
                .batch_allowed(&unit_key(&routes[0], RELAY), clock.now()),
            "fresh primary g1 must not be suppressed"
        );
    }
}

/// Dropped or oversized wire bytes read during a combined comparison must be
/// charged to the account rolling hour via `unstaged_bytes` without inflating
/// surviving matched batch peers' per-route byte quotas, `BudgetShare` bytes,
/// or heavy-group suppression.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropped_or_oversized_wire_bytes_do_not_overcharge_matched_batch_peers() {
    let (account, clock, t0) = timed_account();
    let floor = t0 - HOUR;
    let split = floor + 100;
    let routes = [group(1), group(2)];
    let held_1 = event([1; 32], floor);
    let held_2 = event([2; 32], floor);
    let missing_1 = event([1; 32], floor + 30);
    let missing_1_late = event([1; 32], floor + 200);
    let valid_bytes = missing_1.as_json().len() as u64;
    let dropped_wire_bytes = 200 * 1024u64;

    account.hold(&routes[0], std::slice::from_ref(&held_1));
    account.hold(&routes[1], std::slice::from_ref(&held_2));
    for route in &routes {
        account.goal(route, floor);
        account.rechecked(route, RELAY, t0);
    }
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(vec![held_1, held_2, missing_1, missing_1_late])
        .with_group_batching()
        .checking(&account)
        .build();
    // Simulate 200 KiB of oversized/invalid frames dropped on the wire during
    // Window 1's `fetch_ids` alongside g1's single valid event; because
    // `group_bytes = 100 KiB`, Window 2 immediately hits `BudgetSpent`.
    relay
        .unreported
        .store(valid_bytes + dropped_wire_bytes, Ordering::SeqCst);

    let mut r2 = required(&routes[1], &[RELAY]);
    r2.goal_until = Some(split);
    let host = TestHost::new(
        &account,
        &clock,
        vec![required(&routes[0], &[RELAY]), r2],
        &[&relay],
    );
    for route in &routes {
        host.tails.stand(route, RELAY, t0);
    }
    let mut policy = test_policy();
    policy.staging.group_bytes = 100 * 1024;
    let (mut runner, _handle) = runner(&host, policy);

    assert_eq!(ran(runner.step().await).outcome, Outcome::Advanced);
    assert_eq!(sizes(&relay), [2]);

    let now = clock.now();
    assert_route_bytes(&account, &routes[0], now, valid_bytes);
    assert_route_bytes(&account, &routes[1], now, 0);
    assert_eq!(
        account.usage(now).event_bytes,
        valid_bytes + dropped_wire_bytes,
        "account rolling-hour usage must still charge every wire byte (valid + dropped)"
    );
    assert!(
        runner
            .memory
            .batch_allowed(&unit_key(&routes[0], RELAY), now),
        "dropped/oversized wire bytes tripping BudgetSpent must not falsely suppress surviving matched peer g1"
    );
    assert!(
        runner
            .memory
            .batch_allowed(&unit_key(&routes[1], RELAY), now),
        "dropped/oversized wire bytes must not falsely suppress quiet peer g2"
    );
}

/// Across an explicit `run_pass`, two chats that each spend half of their
/// `group_events` allowance in a combined comparison and then hold no local
/// events in their remaining overlapping owed ranges must NOT fall back into
/// an unbounded quiet-sweep batch (`quantum::run_batch`) that exceeds their
/// remaining per-unit allowances.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_pass_quiet_batch_sweep_fallback_respects_remaining_unit_budget() {
    let (account, clock, t0) = timed_account();
    let floor = t0 - 200;
    let routes = [group(1), group(2)];
    let mut relay_events = Vec::new();
    for (idx, route) in routes.iter().enumerate() {
        let byte = (idx + 1) as u8;
        let held_start = event([byte; 32], floor);
        account.hold(route, std::slice::from_ref(&held_start));
        relay_events.push(held_start);
        account.rechecked(route, RELAY, t0);
        // 32 early missing events each (64 total == `group_events`), certified
        // in Batch 1 so neither chat crosses `heavy_threshold(64, 2) = 33` and
        // both remain eligible with 32 events remaining and no local items in
        // `[floor + 69, t0 - 1]`.
        for offset in 0..32u64 {
            relay_events.push(event([byte; 32], floor + 10 + offset));
        }
        // 60 late missing events each in the remaining overlapping range.
        for offset in 0..60u64 {
            relay_events.push(event([byte; 32], floor + 100 + offset));
        }
    }
    let relay = ModelRelay::new(RELAY, caps(500, true))
        .with_events(relay_events)
        .with_group_batching()
        .checking(&account)
        .build();
    let route_refs: Vec<&Route> = routes.iter().collect();
    let host = account.live_route_host(&clock, &route_refs, &relay, floor, t0);
    let mut policy = test_policy();
    policy.staging.group_events = 64;
    policy.admission_per_turn = 128;
    let (mut runner, _handle) = runner(&host, policy);

    runner.run_pass(Duration::from_secs(30)).await;

    assert!(
        relay.batch_queries().is_empty(),
        "partially-spent chats must not enter an unbounded quiet-sweep batch"
    );
    let audited = host.take_audited();
    let mut pass1_fetched = Vec::with_capacity(routes.len());
    for (idx, route) in routes.iter().enumerate() {
        let byte = (idx + 1) as u8;
        let solo_queries: Vec<SliceQuery> = relay
            .queries()
            .into_iter()
            .filter(|q| {
                q.route
                    == SweepRoute::Group {
                        nostr_group_id: [byte; 32],
                    }
            })
            .collect();
        assert!(
            !solo_queries.is_empty(),
            "chat g{byte} must fall back to a budgeted solo sweep"
        );
        assert!(
            solo_queries
                .iter()
                .all(|q| q.limit.is_some_and(|limit| limit <= 32)),
            "chat g{byte} solo sweep must clamp limit to remaining 32 events (got {solo_queries:?})"
        );
        let obligation = route_obligation(route);
        let events_fetched: u64 = audited
            .iter()
            .filter_map(|(_, kind)| match kind {
                AuditEventKind::RecoveryRunnerFetched {
                    obligation_id,
                    events_fetched,
                    ..
                } if *obligation_id == obligation => Some(*events_fetched),
                _ => None,
            })
            .sum();
        assert!(
            events_fetched > 32 && events_fetched <= 64,
            "chat g{byte} cumulative fetched events must stay within group_events=64 (got {events_fetched})"
        );
        pass1_fetched.push(events_fetched);
        assert!(
            !account.debt(route, RELAY, t0 - 1).is_empty(),
            "chat g{byte} remaining debt must stay owed for the next pass"
        );
        let unit = account.unit(route, RELAY);
        assert_eq!(
            (unit.no_progress, unit.backoff_step),
            (0, 0),
            "chat g{byte} must not be struck on budget exhaustion"
        );
    }

    // Because Pass 1 staged its unproven solo-sweep events rather than
    // discarding them, a fresh pass resets per-pass allowances and batches
    // the two chats in a combined comparison over those newly staged local
    // items, fetching only the remaining un-staged events to finish debt.
    let pass1_batches = sizes(&relay);
    assert!(
        !pass1_batches.is_empty() && pass1_batches.iter().all(|&n| n == 2),
        "first pass should batch both chats in combined comparisons before budgeted solo fallback (got {pass1_batches:?})"
    );
    runner.run_pass(Duration::from_secs(30)).await;
    let all_batches = sizes(&relay);
    assert!(
        all_batches.len() > pass1_batches.len()
            && all_batches[pass1_batches.len()..].iter().all(|&n| n == 2),
        "fresh pass should batch the two chats in a combined comparison once remaining budgets reset (pass1={pass1_batches:?}, all={all_batches:?})"
    );
    assert!(
        relay.batch_queries().is_empty(),
        "chats with staged unproven items should compare rather than re-fetching all 60 events in a quiet-sweep batch"
    );
    let pass2_audited = host.take_audited();
    for (idx, route) in routes.iter().enumerate() {
        let obligation = route_obligation(route);
        let pass2_fetched: u64 = pass2_audited
            .iter()
            .filter_map(|(_, kind)| match kind {
                AuditEventKind::RecoveryRunnerFetched {
                    obligation_id,
                    events_fetched,
                    ..
                } if *obligation_id == obligation => Some(*events_fetched),
                _ => None,
            })
            .sum();
        assert_eq!(
            pass1_fetched[idx] + pass2_fetched,
            92,
            "fresh pass should fetch only the remaining un-staged events for {route:?} (pass1={}, pass2={pass2_fetched})",
            pass1_fetched[idx]
        );
        assert!(
            account.debt(route, RELAY, t0 - 1).is_empty(),
            "fresh pass must finish remaining debt for {route:?}"
        );
    }
}

/// Across an explicit `run_pass`, a chat that spends part of its allowance in a
/// combined comparison and falls back to solo sweep on a dense single second
/// must stay within `group_events`, leave the second owed, and cancel cleanly
/// without calling unbounded `fetch_second` or misclassifying budget exhaustion
/// as a `SaturatedSecond` / `NoProgress` strike.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_pass_solo_sweep_saturated_second_respects_remaining_unit_budget() {
    // 1. Relay cap (10) < remaining allowance (24), dense second holds 50
    //    events: `fetch_slice` returns 10 events without clamping and enters
    //    `Metered::fetch_second`, which must defer via cancellation instead of
    //    fetching all 50 events or striking `SaturatedSecond`.
    // 2. Relay cap (500) > remaining allowance (24), dense second holds 40
    //    events: `fetch_slice` clamps to 24 (< relay cap) and cancels cleanly
    //    without calling `fetch_second` or striking `SaturatedSecond`.
    for (relay_cap, dense_count, expect_second_on_fresh_pass) in
        [(10u32, 50usize, true), (500u32, 40usize, false)]
    {
        let (account, clock, t0) = timed_account();
        let floor = t0 - 100;
        let split = t0 - 2;
        let dense_sec = t0 - 1;
        let routes: Vec<Route> = (1u8..=4).map(group).collect();
        let mut relay_events = Vec::new();
        for (idx, route) in routes.iter().enumerate() {
            let byte = (idx + 1) as u8;
            let held_start = event([byte; 32], floor);
            account.hold(route, std::slice::from_ref(&held_start));
            relay_events.push(held_start);
            account.goal(route, floor);
            account.rechecked(route, RELAY, t0);
        }
        // Window 1 (`[floor, split]`): 40 events for g2 + 8 each for g1/g3/g4
        // (64 total == `group_events`), so Batch 1 certifies `[floor, split]`
        // and stops on `BudgetSpent` before Window 2 (`[dense_sec, dense_sec]`),
        // leaving g2 with 24 remaining events and zero local items at `dense_sec`.
        for offset in 0..40u64 {
            relay_events.push(event([2; 32], floor + 1 + offset));
        }
        for (byte, base) in [(1u8, 41u64), (3u8, 49u64), (4u8, 57u64)] {
            for offset in 0..8u64 {
                relay_events.push(event([byte; 32], floor + base + offset));
            }
        }
        for _ in 0..dense_count {
            relay_events.push(event([2; 32], dense_sec));
        }

        let relay = ModelRelay::new(RELAY, caps(relay_cap, true))
            .with_events(relay_events)
            .with_group_batching()
            .checking(&account)
            .build();
        let runner_routes: Vec<RunnerRoute> = routes
            .iter()
            .enumerate()
            .map(|(idx, route)| {
                let mut r = required(route, &[RELAY]);
                if idx != 1 {
                    r.goal_until = Some(split);
                }
                r
            })
            .collect();
        let host = TestHost::new(&account, &clock, runner_routes, &[&relay]);
        for route in &routes {
            host.tails.stand(route, RELAY, t0);
        }
        let mut policy = test_policy();
        policy.staging.group_events = 64;
        policy.admission_per_turn = 128;
        let (mut runner, _handle) = runner(&host, policy);

        runner.run_pass(Duration::from_secs(30)).await;

        assert!(
            relay.seconds().is_empty(),
            "cap={relay_cap}: budgeted solo sweep must not invoke unbounded fetch_second"
        );
        let g2_queries: Vec<SliceQuery> = relay
            .queries()
            .into_iter()
            .filter(|q| {
                q.route
                    == SweepRoute::Group {
                        nostr_group_id: [2; 32],
                    }
            })
            .collect();
        assert_eq!(
            g2_queries.len(),
            1,
            "cap={relay_cap}: expected one solo slice query on dense_sec (got {g2_queries:?})"
        );
        assert_eq!(
            g2_queries[0].limit,
            Some(relay_cap.min(24)),
            "cap={relay_cap}: solo slice limit must respect min(relay_cap, remaining=24)"
        );

        let g2_obligation = route_obligation(&routes[1]);
        let g2_audits: Vec<(RecoveryRunnerOutcome, RecoveryRunnerFetchEnd, u64)> = host
            .take_audited()
            .into_iter()
            .filter_map(|(_, kind)| match kind {
                AuditEventKind::RecoveryRunnerFetched {
                    obligation_id,
                    outcome,
                    end,
                    events_fetched,
                    ..
                } if obligation_id == g2_obligation => Some((outcome, end, events_fetched)),
                _ => None,
            })
            .collect();
        let g2_events_fetched: u64 = g2_audits.iter().map(|(_, _, events)| *events).sum();
        assert!(
            g2_events_fetched > 40 && g2_events_fetched <= 64,
            "cap={relay_cap}: cumulative fetched events must stay within group_events=64 (got {g2_events_fetched})"
        );
        assert_eq!(
            g2_audits.last().map(|(outcome, end, _)| (*outcome, *end)),
            Some((
                RecoveryRunnerOutcome::Unanswered,
                RecoveryRunnerFetchEnd::Cancelled,
            )),
            "cap={relay_cap}: budget exhaustion on dense_sec must cancel cleanly instead of SaturatedSecond/NoProgress: {g2_audits:?}"
        );
        assert_eq!(
            account.debt(&routes[1], RELAY, t0 - 1),
            [range(dense_sec, dense_sec)],
            "cap={relay_cap}: dense_sec must stay owed for the next pass"
        );
        let unit = account.unit(&routes[1], RELAY);
        assert_eq!(
            (unit.no_progress, unit.backoff_step),
            (0, 0),
            "cap={relay_cap}: g2 must not receive a saturated-second/NoProgress strike"
        );

        // On a fresh pass (no remaining-budget cap), g2 finishes `dense_sec`.
        runner.run_pass(Duration::from_secs(30)).await;
        assert!(
            account.debt(&routes[1], RELAY, t0 - 1).is_empty(),
            "cap={relay_cap}: fresh pass must finish dense_sec"
        );
        if expect_second_on_fresh_pass {
            assert_eq!(
                relay.seconds(),
                [dense_sec],
                "cap={relay_cap}: fresh pass should prove saturated second via fetch_second"
            );
        } else {
            assert!(
                relay.seconds().is_empty(),
                "cap={relay_cap}: fresh pass with cap=500 should count-prove 40 events without fetch_second"
            );
        }
    }
}

/// When a quiet-sweep batch proves an empty first window, then hits its cap on
/// a later window (`uncovered_bytes > 0`) while a concurrent uncover takes back
/// the primary's first-window proof, settling the primary as `Unanswered` must
/// still refund its hourly attempt AND debit the full attributed fetch bytes
/// from its explicit-pass allowance (keeping the reduced report for pacing) so
/// its solo retry does not restart with the full byte allowance.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quiet_batch_taken_back_first_window_and_capped_later_window_refunds_attempt_and_debits_full_bytes()
 {
    let (account, clock, t0) = timed_account();
    let floor = t0 - 200;
    let routes = [group(1), group(2)];
    let mut relay_events = Vec::new();
    // Window 1 (`[floor, floor + 49]`): empty for both routes so the quiet
    // batch proves Window 1 with 0 bytes and advances to Window 2
    // (`[floor + 50, floor + 149]`, grown delta = 100).
    // Window 2: 10 events for primary g1 -> hits relay cap=10, attributing
    // `window2_bytes` to g1 as `uncovered_bytes` and suppressing g1 from
    // batching.
    for offset in 0..10u64 {
        relay_events.push(event([1; 32], floor + 60 + offset));
    }
    let one = relay_events[0].as_json().len() as u64;
    let window2_bytes: u64 = relay_events
        .iter()
        .map(|ev| ev.as_json().len() as u64)
        .sum();
    // Extra events past Window 2 so g1 still owes debt after Window 1 & 2.
    for offset in 0..5u64 {
        relay_events.push(event([1; 32], floor + 160 + offset));
    }
    for route in &routes {
        account.rechecked(route, RELAY, t0);
    }
    // No local held events -> both routes sweep via quiet-sweep batching.
    let relay = ModelRelay::new(RELAY, caps(10, false))
        .with_events(relay_events)
        .with_group_batching()
        .checking(&account)
        .build();
    // Hold the second batch REQ (Window 2) so a concurrent uncover takes back
    // g1's Window 1 proof before `settle_batch` runs.
    relay.gate.hold_from(1);

    let route_refs: Vec<&Route> = routes.iter().collect();
    let host = account.live_route_host(&clock, &route_refs, &relay, floor, t0);
    let mut policy = test_policy();
    policy.sweep.initial_delta = 50;
    policy.staging.group_events = 64;
    policy.staging.group_bytes = window2_bytes + 2 * one;
    policy.slow_route_low_yield_bytes = 5 * one;
    let (mut runner, _handle) = runner(&host, policy);
    let bound = PassBound::within(Duration::from_secs(30));

    let step = tokio::spawn(async move {
        let res = runner.step_within(Some(&bound), false).await;
        (runner, res)
    });
    wait_until("second quiet-batch request", WAIT, || {
        relay.gate.waiting() == 1
    })
    .await;
    account.loss(&routes[0], floor);
    relay.gate.open();

    let (mut runner, res) = step.await.unwrap();
    let ran_step = ran(res);
    assert_eq!(
        ran_step.outcome,
        Outcome::Unanswered,
        "concurrent uncover of Window 1 must settle primary g1 as Unanswered"
    );
    let batch_queries = relay.batch_queries();
    assert_eq!(
        batch_queries.len(),
        2,
        "quiet batch must issue Window 1 (empty) and Window 2 (capped)"
    );
    assert_eq!(
        batch_queries[0].nostr_group_ids[0], [1; 32],
        "g1 must be the batch primary"
    );

    let now = clock.now();
    // Attempt refund: peer g2 settled as Advanced (1 attempt), while primary
    // g1's attempt was refunded on Unanswered.
    assert_eq!(
        account.usage(now).attempts,
        1,
        "primary g1's Unanswered attempt must be refunded while peer g2's counts"
    );
    // Pacing keeps the reduced report (0 covered bytes -> not marked slow).
    assert_eq!(
        account
            .schedule(&routes[0], &policy.unit, now)
            .pacing
            .slow_streak,
        0,
        "uncovered bytes from the capped later window must not mark g1 slow"
    );
    // Explicit-pass remaining allowance must debit the full `window2_bytes`
    // attributed total (leaving `2 * one` bytes), NOT `0`.
    assert_eq!(
        runner
            .memory
            .remaining_batch_budget(&unit_key(&routes[0], RELAY), &policy),
        Some((policy.staging.group_events - 10, 2 * one)),
        "requeued primary must debit full attributed bytes from its pass allowance"
    );
    assert!(
        !runner
            .memory
            .batch_allowed(&unit_key(&routes[0], RELAY), now),
        "capped Window 2 must suppress primary g1 from batching"
    );

    // Step 2: solo retry for g1 in the same explicit pass starts with the grown
    // delta=100 (`[floor, floor + 99]`), hitting the 10 events at `floor + 60..=69`
    // on its first slice (`10 * one > 2 * one` remaining bytes) and stopping
    // immediately at 1 slice instead of halving and continuing with the full
    // `12 * one` byte budget.
    let queries_before_solo = relay.queries().len();
    let bound2 = PassBound::within(Duration::from_secs(30));
    assert!(matches!(
        runner.step_within(Some(&bound2), false).await,
        Step::Ran(_)
    ));
    let solo_queries = &relay.queries()[queries_before_solo..];
    assert_eq!(
        solo_queries.len(),
        1,
        "solo retry must stop after its first slice spends the remaining 2*one bytes (got {solo_queries:?})"
    );
    assert!(
        !account.debt(&routes[0], RELAY, t0 - 1).is_empty(),
        "g1's remaining debt past Window 1 must stay owed for the next pass"
    );
}

/// Across an explicit `run_pass`, a budgeted solo sweep whose remembered-page
/// probe + budget-clamped retry spends the remaining event allowance on a first
/// unproven window must stage the returned retry events as unproven, leave the
/// window owed, settle as `Unanswered` (`Cancelled`), refund the hourly
/// attempt, charge fetched bytes once, and leave the next turn's slice width
/// un-narrowed (both when `remaining_events > relay_cap` so only the probe
/// clamped the retry and when `remaining_events < relay_cap`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_pass_solo_sweep_budget_clamped_retry_settles_unanswered_and_refunds_attempt() {
    type BudgetedCalls = Arc<Mutex<Vec<(SliceQuery, transport_nostr_adapter::sweep::SliceBudget)>>>;

    struct RememberedProbeSweepRelay {
        inner: Box<dyn SweepRelay>,
        target_route: SweepRoute,
        probe_events: u64,
        retry_pool: Vec<Event>,
        budgeted_calls: BudgetedCalls,
        fetched_events: AtomicU64,
        fetched_bytes: AtomicU64,
    }

    #[async_trait]
    impl SweepRelay for RememberedProbeSweepRelay {
        fn caps(&self) -> RelayCaps {
            self.inner.caps()
        }

        async fn fetch_slice(&self, query: SliceQuery) -> SliceReply {
            self.inner.fetch_slice(query).await
        }

        async fn fetch_slice_with_budget(
            &self,
            query: SliceQuery,
            budget: transport_nostr_adapter::sweep::SliceBudget,
        ) -> SliceReply {
            if query.route == self.target_route {
                self.budgeted_calls.lock().unwrap().push((query, budget));
                let retry_count = budget.max_events.saturating_sub(self.probe_events) as usize;
                let events: Vec<Event> =
                    self.retry_pool.iter().take(retry_count).cloned().collect();
                assert_eq!(events.len(), retry_count);
                let one_bytes = events[0].as_json().len() as u64;
                let total_events = self.probe_events + retry_count as u64;
                self.fetched_events
                    .fetch_add(total_events, Ordering::Relaxed);
                self.fetched_bytes
                    .fetch_add(total_events * one_bytes, Ordering::Relaxed);
                return SliceReply::Answered {
                    events,
                    received: retry_count,
                    more: true,
                };
            }
            self.inner.fetch_slice_with_budget(query, budget).await
        }

        fn supports_group_batch_slice(&self) -> bool {
            self.inner.supports_group_batch_slice()
        }

        async fn fetch_group_batch_slice(&self, query: GroupBatchSliceQuery) -> Option<SliceReply> {
            self.inner.fetch_group_batch_slice(query).await
        }

        async fn fetch_second(
            &self,
            route: SweepRoute,
            second: u64,
            cap: Option<u32>,
        ) -> SecondReply {
            self.inner.fetch_second(route, second, cap).await
        }

        fn take_fetched_bytes(&self) -> u64 {
            self.fetched_bytes.swap(0, Ordering::Relaxed) + self.inner.take_fetched_bytes()
        }

        fn take_fetched_events(&self) -> u64 {
            self.fetched_events.swap(0, Ordering::Relaxed) + self.inner.take_fetched_events()
        }

        fn interrupt(&self) -> bool {
            self.inner.interrupt()
        }
    }

    struct ProbeRetryHost {
        inner: Arc<TestHost>,
        target_route: SweepRoute,
        probe_events: u64,
        retry_pool: Vec<Event>,
        budgeted_calls: BudgetedCalls,
    }

    #[async_trait]
    impl RunnerHost for ProbeRetryHost {
        async fn turn<T, F>(&self, turn: F) -> Option<T>
        where
            F: FnOnce(&WorkerTurn<'_>) -> T + Send + 'static,
            T: Send + 'static,
        {
            self.inner.turn(turn).await
        }

        async fn debt_turn<T, F>(
            &self,
            paused: Option<watch::Receiver<bool>>,
            turn: F,
        ) -> Option<StorageResult<T>>
        where
            F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T>
                + Send
                + 'static,
            T: Send + 'static,
        {
            self.inner.debt_turn(paused, turn).await
        }

        async fn begin_turn<T, F>(&self, turn: F) -> Option<StorageResult<T>>
        where
            F: for<'a> FnOnce(&DebtTurn<'a>, &mut Admission<'a>) -> StorageResult<T>
                + Send
                + 'static,
            T: Send + 'static,
        {
            self.inner.begin_turn(turn).await
        }

        async fn relay_caps(&self, relay: &str) -> Option<RelayCaps> {
            self.inner.relay_caps(relay).await
        }

        fn supports_group_batch_slice(&self, relay: &str) -> bool {
            self.inner.supports_group_batch_slice(relay)
        }

        fn sweep_relay(
            &self,
            relay: &str,
            caps: Option<RelayCaps>,
            request_timeout: Duration,
        ) -> Option<Box<dyn SweepRelay>> {
            let inner = self.inner.sweep_relay(relay, caps, request_timeout)?;
            Some(Box::new(RememberedProbeSweepRelay {
                inner,
                target_route: self.target_route,
                probe_events: self.probe_events,
                retry_pool: self.retry_pool.clone(),
                budgeted_calls: Arc::clone(&self.budgeted_calls),
                fetched_events: AtomicU64::new(0),
                fetched_bytes: AtomicU64::new(0),
            }))
        }

        fn compare_relay(
            &self,
            relay: &str,
            caps: RelayCaps,
            request_timeout: Duration,
        ) -> Option<Box<dyn CompareRelay>> {
            self.inner.compare_relay(relay, caps, request_timeout)
        }

        async fn deliveries(&self, relay: &str, event: Event) -> Option<Vec<TransportDelivery>> {
            self.inner.deliveries(relay, event).await
        }

        async fn admit_staged(
            &self,
            deliveries: Vec<TransportDelivery>,
            scope_group: Option<cgka_traits::GroupId>,
        ) -> Option<Vec<Result<Admitted, &'static str>>> {
            self.inner.admit_staged(deliveries, scope_group).await
        }

        fn now_seconds(&self) -> u64 {
            self.inner.now_seconds()
        }

        fn relay_connections(&self) -> Option<watch::Receiver<BTreeMap<String, u64>>> {
            self.inner.relay_connections()
        }

        fn relays_heard(&self) -> Option<watch::Receiver<BTreeMap<String, u64>>> {
            self.inner.relays_heard()
        }

        fn surveyed(&self, catching_up: Arc<BTreeSet<TransportReconciliationRoute>>) {
            self.inner.surveyed(catching_up);
        }
    }

    for relay_cap in [20u32, 500u32] {
        let (account, clock, t0) = timed_account();
        let floor = t0 - 200;
        let split = floor + 98;
        let routes: Vec<Route> = (1u8..=4).map(group).collect();
        let mut relay_events = Vec::new();
        for (idx, route) in routes.iter().enumerate() {
            let byte = (idx + 1) as u8;
            let held_start = event([byte; 32], floor);
            account.hold(route, std::slice::from_ref(&held_start));
            relay_events.push(held_start);
            account.goal(route, floor);
            account.rechecked(route, RELAY, t0);
        }
        // Batch 1 certifies `[floor, split]` (40 events for g2 + 8 each for
        // g1/g3/g4 == 64 == `group_events`), leaving g2 with 24 remaining
        // events and zero local items in `[split + 1, t0 - 1]`.
        let mut batch1_bytes = 0u64;
        let mut g2_batch1_bytes = 0u64;
        for offset in 0..40u64 {
            let ev = event([2; 32], floor + 1 + offset);
            let bytes = ev.as_json().len() as u64;
            batch1_bytes += bytes;
            g2_batch1_bytes += bytes;
            relay_events.push(ev);
        }
        for (byte, base) in [(1u8, 41u64), (3u8, 49u64), (4u8, 57u64)] {
            for offset in 0..8u64 {
                let ev = event([byte; 32], floor + base + offset);
                batch1_bytes += ev.as_json().len() as u64;
                relay_events.push(ev);
            }
        }
        let late_events: Vec<Event> = (0..15u64)
            .map(|offset| event([2; 32], split + 1 + offset))
            .collect();
        let expected_solo_bytes = 24 * late_events[0].as_json().len() as u64;
        relay_events.extend(late_events.iter().cloned());

        let relay = ModelRelay::new(RELAY, caps(relay_cap, true))
            .with_events(relay_events)
            .with_group_batching()
            .checking(&account)
            .build();
        let runner_routes: Vec<RunnerRoute> = routes
            .iter()
            .enumerate()
            .map(|(idx, route)| {
                let mut r = required(route, &[RELAY]);
                if idx != 1 {
                    r.goal_until = Some(split);
                }
                r
            })
            .collect();
        let inner_host = TestHost::new(&account, &clock, runner_routes, &[&relay]);
        for route in &routes {
            inner_host.tails.stand(route, RELAY, t0);
        }
        let budgeted_calls: BudgetedCalls = Arc::default();
        let target_route = SweepRoute::Group {
            nostr_group_id: [2; 32],
        };
        let wrapped_host = Arc::new(ProbeRetryHost {
            inner: Arc::clone(&inner_host),
            target_route,
            probe_events: 10,
            retry_pool: late_events.clone(),
            budgeted_calls: Arc::clone(&budgeted_calls),
        });
        let mut policy = test_policy();
        policy.staging.group_events = 64;
        policy.admission_per_turn = 128;
        let (mut runner, _handle) = RecoveryRunner::new(
            wrapped_host,
            policy,
            recovery_credits::private_recovery_credit_pool_for_test(),
        );

        // Pass 1: g2's budgeted solo sweep runs a 10-event remembered probe +
        // 14-event clamped retry (`10 + 14 == 24`), settles `Unanswered`,
        // refunds the hourly attempt, and leaves its slice width un-narrowed.
        runner.run_pass(Duration::from_secs(30)).await;

        let calls = budgeted_calls.lock().unwrap().clone();
        assert_eq!(
            calls.len(),
            1,
            "cap={relay_cap}: expected one budgeted solo sweep call (got {calls:?})"
        );
        let (pass1_query, pass1_budget) = calls[0];
        assert_eq!(pass1_query.limit, Some(relay_cap));
        assert_eq!(pass1_budget.max_events, 24);
        assert!(
            pass1_query.until > pass1_query.since,
            "cap={relay_cap}: first unproven solo window must span multiple seconds: {pass1_query:?}"
        );

        let all_audits: Vec<(
            String,
            RecoveryRunnerOutcome,
            RecoveryRunnerFetchEnd,
            u64,
            u64,
        )> = inner_host
            .take_audited()
            .into_iter()
            .filter_map(|(_, kind)| match kind {
                AuditEventKind::RecoveryRunnerFetched {
                    obligation_id,
                    outcome,
                    end,
                    events_fetched,
                    events_staged,
                    ..
                } => Some((obligation_id, outcome, end, events_fetched, events_staged)),
                _ => None,
            })
            .collect();
        let g2_obligation = route_obligation(&routes[1]);
        let g2_audits: Vec<(RecoveryRunnerOutcome, RecoveryRunnerFetchEnd, u64, u64)> = all_audits
            .iter()
            .filter_map(|(id, outcome, end, fetched, staged)| {
                (*id == g2_obligation).then_some((*outcome, *end, *fetched, *staged))
            })
            .collect();
        assert_eq!(
            g2_audits.last().copied(),
            Some((
                RecoveryRunnerOutcome::Unanswered,
                RecoveryRunnerFetchEnd::Cancelled,
                24,
                14,
            )),
            "cap={relay_cap}: budget-capped solo retry must stage its 14 retry events and settle Unanswered/Cancelled: {g2_audits:?}"
        );
        let g2_events_fetched: u64 = g2_audits.iter().map(|(_, _, events, _)| *events).sum();
        assert_eq!(
            g2_events_fetched, 64,
            "cap={relay_cap}: g2 must stay within group_events=64"
        );
        assert_eq!(
            account.staged_events(&routes[1]),
            14,
            "cap={relay_cap}: first pass must retain the 14 returned retry events as unproven"
        );
        let non_unanswered = all_audits
            .iter()
            .filter(|(_, outcome, _, _, _)| *outcome != RecoveryRunnerOutcome::Unanswered)
            .count() as u64;
        assert_eq!(
            account.usage(clock.now()).attempts,
            non_unanswered,
            "cap={relay_cap}: hourly attempt for Unanswered budget-capped solo retry must be refunded"
        );
        assert_eq!(
            account.usage(clock.now()).event_bytes,
            batch1_bytes + expected_solo_bytes,
            "cap={relay_cap}: staged retry bytes must be charged once with no double-charging"
        );
        assert_route_bytes(
            &account,
            &routes[1],
            clock.now(),
            g2_batch1_bytes + expected_solo_bytes,
        );
        let unit = account.unit(&routes[1], RELAY);
        assert_eq!(
            (unit.no_progress, unit.backoff_step),
            (0, 0),
            "cap={relay_cap}: budget-capped solo retry must not strike g2"
        );
        assert_eq!(
            (pass1_query.since, pass1_query.until),
            (split + 1, t0 - 1),
            "cap={relay_cap}: solo sweep should ask for the full remaining range"
        );
        assert_eq!(
            unit.slice_width_seconds, None,
            "cap={relay_cap}: budget-capped solo retry must not persist a narrowed slice width"
        );
        assert_eq!(
            account
                .schedule(&routes[1], &policy.unit, clock.now())
                .pacing
                .slow_streak,
            0,
            "cap={relay_cap}: budget-capped solo retry must not slow-pace g2"
        );
        assert_eq!(
            account.debt(&routes[1], RELAY, t0 - 1),
            [range(split + 1, t0 - 1)],
            "cap={relay_cap}: unproven window must stay owed for the next pass"
        );

        // Pass 2 (fresh pass, unbudgeted): starts with the exact same
        // un-narrowed window, reuses the 14 staged events so only the single
        // remaining event is fetched, and finishes g2's remaining debt cleanly.
        let comparisons_before_pass2 = relay.comparisons().len();
        let fetched_ids_before_pass2 = relay.fetched_ids().len();
        runner.run_pass(Duration::from_secs(30)).await;
        assert_eq!(
            budgeted_calls.lock().unwrap().len(),
            1,
            "cap={relay_cap}: fresh pass must run unbudgeted"
        );
        let pass2_comparisons: Vec<SweepRange> = relay
            .comparisons()
            .into_iter()
            .skip(comparisons_before_pass2)
            .collect();
        assert_eq!(
            pass2_comparisons,
            vec![SweepRange {
                since: pass1_query.since,
                until: pass1_query.until,
            }],
            "cap={relay_cap}: next turn must not be narrowed by the prior budget-capped retry"
        );
        let pass2_fetched: Vec<_> = relay
            .fetched_ids()
            .into_iter()
            .skip(fetched_ids_before_pass2)
            .collect();
        assert_eq!(
            pass2_fetched,
            vec![late_events[14].id],
            "cap={relay_cap}: next turn must fetch only the remaining unseen event instead of refetching the 14 staged retry events"
        );
        assert!(
            account.debt(&routes[1], RELAY, t0 - 1).is_empty(),
            "cap={relay_cap}: fresh pass must finish g2's remaining debt"
        );
        assert_eq!(
            account.staged_events(&routes[1]),
            0,
            "cap={relay_cap}: fresh pass must admit all staged events once the window is proved"
        );
        let admitted_ids: BTreeSet<Vec<u8>> =
            account.admitted().into_iter().map(|(_, id)| id).collect();
        for ev in &late_events {
            assert!(
                admitted_ids.contains(ev.id.as_bytes().as_slice()),
                "cap={relay_cap}: expected late event {} to be admitted",
                ev.id
            );
        }
    }
}
