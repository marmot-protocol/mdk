//! Retry state tests.

use super::*;
use crate::{RecoveryCoverageProof, RecoveryCoverageSlice, SqlCipherKey, SqliteAccountStorage};
use cgka_traits::storage::StorageError;

const RELAY: &str = "wss://a.example";
const OTHER: &str = "wss://b.example";
const NOW: u64 = 1_000_000;

impl RecoveryUnitPolicy {
    pub(crate) const fn for_test(break_after_no_progress: u32) -> Self {
        Self {
            backoff_base_seconds: 30,
            backoff_cap_seconds: 3_600,
            break_after_no_progress,
            unreachable_retry_seconds: 30,
            cooldown_after_unreachable: 3,
            cooldown_base_seconds: 60,
            cooldown_cap_seconds: 3_600,
            max_attempts_per_hour: 720,
            max_event_bytes_per_hour: 256 << 20,
            recheck_interval_seconds: 86_400,
            recheck_after_cooldown_seconds: 3_600,
            recheck_cooldown_skew_seconds: 900,
            probe_base_seconds: 3_600,
            probe_cap_seconds: 86_400,
            max_broken_probes: 10,
            slow_route_demote_streak: 2,
            slow_route_backoff_streak: 4,
            slow_route_backoff_base_seconds: 30,
            slow_route_backoff_cap_seconds: 1_800,
            max_route_attempts_per_hour: 600,
            max_route_event_bytes_per_hour: 128 << 20,
        }
    }
}

const POLICY: RecoveryUnitPolicy = RecoveryUnitPolicy::for_test(6);

fn group(byte: u8) -> TransportReconciliationRoute {
    TransportReconciliationRoute::Group([byte; 32])
}

fn range(since: u64, until: u64) -> RecoveryCoverageRange {
    RecoveryCoverageRange {
        since_seconds: since,
        until_seconds: until,
    }
}

fn cover(
    app: &SqliteAppStorage,
    route: &TransportReconciliationRoute,
    relay: &str,
    covered: (u64, u64),
) {
    app.record_recovery_coverage(
        &[RecoveryCoverageSlice {
            route,
            relay,
            since_seconds: covered.0,
            until_seconds: covered.1,
            proof: RecoveryCoverageProof::SweepSlice,
        }],
        NOW,
    )
    .unwrap();
}

/// A route owing from `since`, with `covered` proved on `RELAY`.
fn owing(
    app: &SqliteAppStorage,
    route: &TransportReconciliationRoute,
    since: u64,
    covered: (u64, u64),
) {
    app.widen_recovery_coverage_goals(
        std::slice::from_ref(route),
        since,
        crate::CopyFloorReason::Clamp,
    )
    .unwrap();
    cover(app, route, RELAY, covered);
}

fn settle(
    app: &SqliteAppStorage,
    route: &TransportReconciliationRoute,
    relay: &str,
    outcome: RecoveryUnitOutcome,
    now: u64,
) -> RecoveryUnit {
    app.begin_recovery_unit_attempt(route, relay, None, now)
        .unwrap();
    app.settle_recovery_unit(route, relay, outcome, &POLICY, now)
        .unwrap()
}

/// Spend a unit's no-progress budget, which breaks it.
fn break_unit(
    app: &SqliteAppStorage,
    route: &TransportReconciliationRoute,
    now: u64,
) -> RecoveryUnit {
    let mut unit = None;
    for _ in 0..POLICY.break_after_no_progress {
        unit = Some(settle(
            app,
            route,
            RELAY,
            RecoveryUnitOutcome::NoProgress,
            now,
        ));
    }
    unit.unwrap()
}

fn health(app: &SqliteAppStorage, relay: &str) -> RecoveryRelayHealth {
    app.recovery_relay_health(relay).unwrap().unwrap()
}

fn unit(app: &SqliteAppStorage, route: &TransportReconciliationRoute, relay: &str) -> RecoveryUnit {
    app.recovery_unit(route, relay).unwrap().unwrap()
}

/// Each outcome settles the unit, its relay and the account's budget in one
/// way. Progress rearms the unit and ends the relay's streak; nothing owed
/// refunds the attempt and resets an active unit; a rate limit cools the
/// relay without charging the unit; a refusal breaks the unit at once
/// without spending its budget and schedules its first probe; a preempted call and a local failure change
/// nothing and refund the attempt.
#[test]
fn each_outcome_settles_the_unit_its_relay_and_the_budget() {
    use RecoveryUnitOutcome as Outcome;
    struct Row {
        name: &'static str,
        earlier: &'static [Outcome],
        outcome: Outcome,
        at: u64,
        /// state, no_progress, backoff_step, next_attempt_at_seconds,
        /// parked, last_served_at_seconds
        unit: (RecoveryUnitState, u32, u32, u64, bool, Option<u64>),
        /// unreachable_streak, cooldown_step, cooldown
        relay: (u32, u32, Option<(u64, u64)>),
        attempts: u64,
    }
    let active = RecoveryUnitState::Active;
    let rows = [
        Row {
            name: "advanced",
            earlier: &[Outcome::NoProgress, Outcome::Unreachable],
            outcome: Outcome::Advanced,
            at: NOW + 1,
            unit: (active, 0, 0, 0, false, Some(NOW + 1)),
            relay: (0, 0, None),
            attempts: 3,
        },
        Row {
            name: "nothing owed",
            earlier: &[Outcome::NoProgress],
            outcome: Outcome::NothingOwed,
            at: NOW,
            unit: (active, 0, 0, 0, false, Some(NOW)),
            relay: (0, 0, None),
            attempts: 1,
        },
        Row {
            name: "rate limited",
            earlier: &[],
            outcome: Outcome::RateLimited,
            at: NOW,
            unit: (active, 0, 0, 0, false, Some(NOW)),
            relay: (0, 1, Some((NOW, NOW + 60))),
            attempts: 1,
        },
        Row {
            name: "refused",
            earlier: &[Outcome::NoProgress],
            outcome: Outcome::Refused,
            at: NOW,
            unit: (
                RecoveryUnitState::Broken(RecoveryUnitBreak::Refused),
                1,
                1,
                NOW + POLICY.probe_base_seconds,
                true,
                Some(NOW),
            ),
            relay: (0, 0, None),
            attempts: 2,
        },
        Row {
            name: "unanswered",
            earlier: &[Outcome::NoProgress],
            outcome: Outcome::Unanswered,
            at: NOW + 5,
            // As the earlier answer left it: one backoff of the base.
            unit: (active, 1, 1, NOW + 30, false, Some(NOW + 5)),
            relay: (0, 0, None),
            attempts: 1,
        },
        Row {
            name: "local failure",
            earlier: &[Outcome::NoProgress],
            outcome: Outcome::LocalFailure,
            at: NOW + 5,
            // As the earlier answer left it: one backoff of the base.
            unit: (active, 1, 1, NOW + 30, false, Some(NOW + 5)),
            relay: (0, 0, None),
            attempts: 1,
        },
    ];
    for row in rows {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let app = storage.app_storage();
        let route = group(1);
        for earlier in row.earlier {
            settle(&app, &route, RELAY, *earlier, NOW);
        }
        let settled = settle(&app, &route, RELAY, row.outcome, row.at);
        assert_eq!(
            (
                settled.state,
                settled.no_progress,
                settled.backoff_step,
                settled.next_attempt_at_seconds,
                settled.park.is_some(),
                settled.last_served_at_seconds,
            ),
            row.unit,
            "{}",
            row.name
        );
        let (unreachable_streak, cooldown_step, cooldown) = row.relay;
        assert!(
            health(&app, RELAY)
                == RecoveryRelayHealth {
                    relay: RELAY.to_owned(),
                    unreachable_streak,
                    cooldown_step,
                    cooldown,
                    caps: None,
                    caps_fetched_at_seconds: None,
                },
            "{}",
            row.name
        );
        assert_eq!(
            app.recovery_account_usage(row.at).unwrap().attempts,
            row.attempts,
            "{}",
            row.name
        );
    }
}

/// A broken unit that holds no probe keeps its park and its spans whatever
/// it answers.
#[test]
fn a_broken_unit_without_a_probe_keeps_its_park_whatever_it_answers() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    owing(&app, &route, NOW - 1_000, (NOW - 1_000, NOW - 501));
    let broken = break_unit(&app, &route, NOW);
    let spans = app.recovery_unit_spans(&route, RELAY).unwrap();
    assert!(!spans.is_empty());
    for (outcome, at) in [
        (RecoveryUnitOutcome::NothingOwed, NOW + 10),
        (RecoveryUnitOutcome::NoProgress, NOW + 20),
        (RecoveryUnitOutcome::Refused, NOW + 30),
    ] {
        let still = settle(&app, &route, RELAY, outcome, at);
        assert_eq!(still.state, broken.state, "{outcome:?}");
        assert_eq!(still.park, broken.park, "{outcome:?}");
        assert_eq!(
            app.recovery_unit_spans(&route, RELAY).unwrap(),
            spans,
            "{outcome:?}"
        );
    }
}

/// The integers a unit and its spans store are a persisted format: unit
/// state 0 active, 1 broken, 2 retired; broken reason 0 no progress, 1
/// refused; span kind 0 parked, 1 retired, with reason 0 dismissed and 1
/// route gone. A build that renumbers one reads every stored row wrong.
#[test]
fn units_and_spans_store_their_codes_by_value() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let routes = [group(1), group(2), group(3), group(4), group(5)];
    for route in &routes {
        owing(&app, route, NOW - 1_000, (NOW - 1_000, NOW - 501));
    }
    break_unit(&app, &routes[0], NOW);
    settle(&app, &routes[1], RELAY, RecoveryUnitOutcome::Refused, NOW);
    break_unit(&app, &routes[2], NOW);
    app.retire_route_park_as_converted(&routes[2]);
    break_unit(&app, &routes[3], NOW);
    app.retire_gone_recovery_units(&routes[3], None, NOW)
        .unwrap();
    settle(&app, &routes[4], RELAY, RecoveryUnitOutcome::Advanced, NOW);
    let conn = storage.lock().unwrap();
    let stored: Vec<_> = routes
        .iter()
        .map(|route| {
            let id = route.storage_key().1;
            let unit = conn
                .query_row(
                    "SELECT state, broken_reason FROM account_recovery_units
                     WHERE route_id = ?1 AND relay = ?2",
                    params![id, RELAY],
                    |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Option<i64>>(1)?)),
                )
                .unwrap();
            let spans = conn
                .prepare(
                    "SELECT kind, reason FROM account_recovery_unit_spans
                     WHERE route_id = ?1 AND relay = ?2 ORDER BY kind, since_seconds",
                )
                .unwrap()
                .query_map(params![id, RELAY], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, Option<i64>>(1)?))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            (unit, spans)
        })
        .collect();
    assert_eq!(
        stored,
        vec![
            ((1, Some(0)), vec![(0, None)]),
            ((1, Some(1)), vec![(0, None)]),
            ((2, None), vec![(1, Some(0))]),
            ((2, None), vec![(1, Some(1))]),
            ((0, None), vec![]),
        ]
    );
}

/// Each answer without progress doubles the backoff from its base, and the
/// budget's last one breaks the unit and parks what it still owes.
#[test]
fn no_progress_backs_off_doubling_and_breaks_at_the_budget() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    owing(&app, &route, NOW - 1_000, (NOW - 1_000, NOW - 501));
    let mut waits = Vec::new();
    for _ in 1..POLICY.break_after_no_progress {
        let backing_off = settle(&app, &route, RELAY, RecoveryUnitOutcome::NoProgress, NOW);
        assert_eq!(backing_off.state, RecoveryUnitState::Active);
        waits.push(backing_off.next_attempt_at_seconds - NOW);
    }
    assert_eq!(waits, vec![30, 60, 120, 240, 480]);
    let broken = settle(&app, &route, RELAY, RecoveryUnitOutcome::NoProgress, NOW);
    assert_eq!(
        broken.state,
        RecoveryUnitState::Broken(RecoveryUnitBreak::NoProgress)
    );
    assert_eq!(
        broken.park,
        Some(RecoveryUnitPark {
            revision: 1,
            parked_at_seconds: NOW
        })
    );
    assert_eq!(
        app.recovery_unit_spans(&route, RELAY).unwrap(),
        vec![RecoveryUnitSpan {
            range: range(NOW - 500, NOW),
            retired: None
        }]
    );
    assert!(
        app.recovery_unit_debt(&route, RELAY, NOW)
            .unwrap()
            .is_empty(),
        "parked debt is not pursued"
    );
}

/// An unreachable relay costs the unit no budget and the unit retries after
/// the relay delay; the third in a row cools the relay down, each further
/// cooldown in the spell doubles, a bare reconnect preserves the spell, and a
/// recovery answer ends it.
#[test]
fn unreachable_waits_and_cools_the_relay_after_three() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    for _ in 0..2 {
        let waiting = settle(&app, &route, RELAY, RecoveryUnitOutcome::Unreachable, NOW);
        assert_eq!(waiting.no_progress, 0);
        assert_eq!(waiting.next_attempt_at_seconds, NOW + 30);
    }
    assert_eq!(health(&app, RELAY).cooldown, None);
    settle(&app, &route, RELAY, RecoveryUnitOutcome::Unreachable, NOW);
    assert_eq!(health(&app, RELAY).cooldown, Some((NOW, NOW + 60)));
    settle(
        &app,
        &route,
        RELAY,
        RecoveryUnitOutcome::Unreachable,
        NOW + 60,
    );
    let cooled = health(&app, RELAY);
    assert_eq!(cooled.unreachable_streak, 4);
    assert_eq!(
        cooled.cooldown,
        Some((NOW, NOW + 180)),
        "the spell keeps its start"
    );
    assert_eq!(app.recovery_account_usage(NOW + 60).unwrap().attempts, 4);
    // A bare reconnect notification reports the active cooldown spell without
    // wiping unreachable_streak, cooldown_step, or the active cooldown until a
    // recovery attempt actually answers.
    assert_eq!(
        app.record_recovery_relay_reconnected(RELAY, &POLICY, NOW + 60)
            .unwrap(),
        Some(NOW)
    );
    let reconnected = health(&app, RELAY);
    assert_eq!(
        (
            reconnected.unreachable_streak,
            reconnected.cooldown_step,
            reconnected.cooldown
        ),
        (4, 2, Some((NOW, NOW + 180)))
    );
    // A second reconnect flap still sees the same active spell and does not
    // reset backoff; an Unreachable probe continues doubling the cooldown.
    assert_eq!(
        app.record_recovery_relay_reconnected(RELAY, &POLICY, NOW + 65)
            .unwrap(),
        Some(NOW)
    );
    settle(
        &app,
        &route,
        RELAY,
        RecoveryUnitOutcome::Unreachable,
        NOW + 65,
    );
    let doubled = health(&app, RELAY);
    assert_eq!(
        (
            doubled.unreachable_streak,
            doubled.cooldown_step,
            doubled.cooldown
        ),
        (5, 3, Some((NOW, NOW + 65 + 240)))
    );
    // Once a probe actually answers, the streak, step, and cooldown all reset.
    settle(&app, &route, RELAY, RecoveryUnitOutcome::Advanced, NOW + 70);
    let answered = health(&app, RELAY);
    assert_eq!(
        (
            answered.unreachable_streak,
            answered.cooldown_step,
            answered.cooldown
        ),
        (0, 0, None)
    );
    assert_eq!(
        app.record_recovery_relay_reconnected(RELAY, &POLICY, NOW + 70)
            .unwrap(),
        None
    );
}

/// Reconnecting a relay clears unreachable retry waits on that relay for
/// active (even after a single unreachable attempt before cooldown), retired,
/// and probing broken units while keeping longer `NoProgress` backoffs,
/// progress/backoff counters, timed probes for parked broken units, and other
/// relays untouched.
#[test]
fn reconnect_clears_unreachable_unit_waits_but_keeps_broken_probes() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let (active, retired, probing, parked, other) =
        (group(1), group(2), group(3), group(4), group(5));
    for route in [&retired, &probing, &parked] {
        owing(&app, route, NOW - 1_000, (NOW - 1_000, NOW - 501));
    }

    // Retired unit waiting on a 60s NoProgress doubling backoff (step 1 -> 2,
    // `next_attempt_at_seconds = NOW + 60`), never unreachable.
    break_unit(&app, &retired, NOW);
    app.retire_route_park_as_converted(&retired);
    settle(
        &app,
        &retired,
        RELAY,
        RecoveryUnitOutcome::NoProgress,
        NOW - 30,
    );
    settle(&app, &retired, RELAY, RecoveryUnitOutcome::NoProgress, NOW);
    assert_eq!(
        unit(&app, &retired, RELAY).next_attempt_at_seconds,
        NOW + 60
    );

    // Broken unit holding an armed probe.
    break_unit(&app, &probing, NOW);
    app.uncover_recovery_coverage(
        std::slice::from_ref(&probing),
        NOW - 700,
        crate::CopyFloorReason::Loss,
    )
    .unwrap();
    assert!(unit(&app, &probing, RELAY).probe);

    // Broken unit parked waiting for its timed probe (`probe = 0`).
    let parked_before = settle(&app, &parked, RELAY, RecoveryUnitOutcome::Refused, NOW);
    assert_eq!(
        (
            parked_before.state,
            parked_before.probe,
            parked_before.next_attempt_at_seconds,
        ),
        (
            RecoveryUnitState::Broken(RecoveryUnitBreak::Refused),
            false,
            NOW + POLICY.probe_base_seconds,
        )
    );

    // Unrelated relay unit waiting on its own unreachable retry.
    settle(&app, &other, OTHER, RecoveryUnitOutcome::Unreachable, NOW);
    assert_eq!(unit(&app, &other, OTHER).next_attempt_at_seconds, NOW + 30);

    // A single unreachable attempt on `RELAY` (no cooldown yet) sets a 30s
    // per-unit wait. Reconnecting clears it immediately without disturbing the
    // retired unit's 60s NoProgress backoff, the parked broken unit, or `OTHER`.
    settle(&app, &active, RELAY, RecoveryUnitOutcome::Unreachable, NOW);
    assert_eq!(
        (
            health(&app, RELAY).unreachable_streak,
            health(&app, RELAY).cooldown,
            unit(&app, &active, RELAY).next_attempt_at_seconds,
        ),
        (1, None, NOW + 30)
    );
    assert_eq!(
        app.record_recovery_relay_reconnected(RELAY, &POLICY, NOW + 5)
            .unwrap(),
        None
    );
    // Unreachable streak stays intact until a recovery attempt actually answers.
    assert_eq!(health(&app, RELAY).unreachable_streak, 1);
    let active_after = unit(&app, &active, RELAY);
    assert_eq!(
        (
            active_after.state,
            active_after.no_progress,
            active_after.backoff_step,
            active_after.next_attempt_at_seconds,
        ),
        (RecoveryUnitState::Active, 0, 0, 0)
    );
    let retired_after = unit(&app, &retired, RELAY);
    assert_eq!(
        (
            retired_after.state,
            retired_after.no_progress,
            retired_after.backoff_step,
            retired_after.next_attempt_at_seconds,
        ),
        (RecoveryUnitState::Retired, 2, 2, NOW + 60)
    );
    assert!(unit(&app, &parked, RELAY) == parked_before);
    assert_eq!(unit(&app, &other, OTHER).next_attempt_at_seconds, NOW + 30);

    // Once due, unreachable waits on retired units clear on reconnect while
    // probing broken units re-park under the finite probe budget (so a
    // permanently unreachable relay cannot spin past `max_broken_probes`, and
    // reconnect preserves their growing timed-probe schedule).
    settle(
        &app,
        &retired,
        RELAY,
        RecoveryUnitOutcome::Unreachable,
        NOW + 60,
    );
    settle(
        &app,
        &probing,
        RELAY,
        RecoveryUnitOutcome::Unreachable,
        NOW + 60,
    );
    assert_eq!(
        unit(&app, &retired, RELAY).next_attempt_at_seconds,
        NOW + 90
    );
    assert_eq!(
        (
            unit(&app, &probing, RELAY).probe,
            unit(&app, &probing, RELAY).backoff_step,
            unit(&app, &probing, RELAY).next_attempt_at_seconds,
        ),
        (false, 2, NOW + 60 + 2 * POLICY.probe_base_seconds)
    );
    // The two additional unreachable outcomes raised the preserved streak
    // from 1 -> 3, entering cooldown at NOW + 60; reconnecting at NOW + 65
    // reports that active cooldown spell without wiping it while still
    // clearing the retired unit's short unreachable wait and leaving the
    // re-parked broken probe schedule intact.
    assert_eq!(
        app.record_recovery_relay_reconnected(RELAY, &POLICY, NOW + 65)
            .unwrap(),
        Some(NOW + 60)
    );
    assert_eq!(health(&app, RELAY).unreachable_streak, 3);
    let retired_after = unit(&app, &retired, RELAY);
    assert_eq!(
        (
            retired_after.state,
            retired_after.no_progress,
            retired_after.backoff_step,
            retired_after.next_attempt_at_seconds,
        ),
        (RecoveryUnitState::Retired, 2, 2, 0)
    );
    let probing_after = unit(&app, &probing, RELAY);
    assert_eq!(
        (
            probing_after.state,
            probing_after.probe,
            probing_after.backoff_step,
            probing_after.next_attempt_at_seconds,
        ),
        (
            RecoveryUnitState::Broken(RecoveryUnitBreak::NoProgress),
            false,
            2,
            NOW + 60 + 2 * POLICY.probe_base_seconds,
        )
    );
    assert!(unit(&app, &parked, RELAY) == parked_before);
    assert_eq!(unit(&app, &other, OTHER).next_attempt_at_seconds, NOW + 30);
    assert_eq!(health(&app, OTHER).unreachable_streak, 1);
}

/// A cooldown spell longer than the bound makes every re-check on its relay
/// due in the write that ends it:
/// - not-yet-overdue completed units are scoped to `[since - skew, now]` while
///   preserving `completed_at_seconds` (so completing the scoped pass never
///   postpones the next full periodic pass),
/// - already-overdue completed units (`completed_at + recheck_interval <= now`)
///   promote directly to `(None, None)` from the window floor,
/// - in-progress full passes keep `MIN(position, since - skew)` with `None`,
/// - already-due full passes preserve `(None, None)`.
///
/// A shorter spell and other relays' passes are left alone.
#[test]
fn a_long_cooldown_makes_the_relays_rechecks_due_as_it_ends() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let (first, second, older_in_progress, newer_in_progress, already_due, overdue) =
        (group(1), group(2), group(3), group(4), group(5), group(6));
    let finished = |app: &SqliteAppStorage, route, relay, at| {
        app.begin_recovery_unit_attempt(route, relay, None, at)
            .unwrap();
        let revision = unit(app, route, relay).recheck.revision;
        assert!(
            app.record_recovery_recheck(route, relay, revision, 0, true, at)
                .unwrap()
        );
    };
    let cool = |app: &SqliteAppStorage, at| {
        for _ in 0..3 {
            settle(app, &first, RELAY, RecoveryUnitOutcome::Unreachable, at);
        }
    };
    let pass = |app: &SqliteAppStorage, route, relay| {
        let pass = unit(app, route, relay).recheck;
        (pass.position_seconds, pass.completed_at_seconds)
    };
    let done = |at| (None, Some(at));
    let scoped = |since: u64, prior_completed: u64| {
        (
            Some(since.saturating_sub(POLICY.recheck_cooldown_skew_seconds)),
            Some(prior_completed),
        )
    };

    // A short spell ended by an answer changes no pass.
    finished(&app, &second, RELAY, NOW);
    cool(&app, NOW);
    settle(
        &app,
        &first,
        RELAY,
        RecoveryUnitOutcome::NoProgress,
        NOW + 3_600,
    );
    assert_eq!(pass(&app, &second, RELAY), done(NOW));

    // A long one ended by a re-check's answer scopes not-yet-overdue completed
    // units to `since - skew` while preserving `completed_at_seconds`, promotes
    // already-overdue units directly to `(None, None)`, keeps
    // `MIN(position, since - skew)` for in-progress full passes, preserves
    // `(None, None)` on already-due full passes, and leaves other relays alone.
    let spell_since = NOW + 3_600;
    let spell_end = spell_since + 3_601;
    let spell_from = spell_since - POLICY.recheck_cooldown_skew_seconds;
    finished(&app, &first, RELAY, spell_since);
    finished(&app, &second, RELAY, spell_since);
    finished(&app, &second, OTHER, spell_since);
    // Already-overdue unit: last full pass completed more than 24h before `spell_end`.
    let overdue_completed = spell_end - POLICY.recheck_interval_seconds;
    finished(&app, &overdue, RELAY, overdue_completed);
    // In-progress full pass with an older position (< since - skew): must stay at older_pos.
    let older_pos = spell_from - 500;
    app.record_recovery_recheck(&older_in_progress, RELAY, 0, older_pos, false, spell_since)
        .unwrap();
    // In-progress full pass with a newer position (> since - skew): must pull back to spell_from.
    let newer_pos = spell_from + 500;
    app.record_recovery_recheck(&newer_in_progress, RELAY, 0, newer_pos, false, spell_since)
        .unwrap();
    // Already-due full pass (`position = None, completed_at = None`): must stay `(None, None)`.
    app.make_recovery_recheck_due(&already_due, Some(RELAY), None)
        .unwrap();
    assert_eq!(pass(&app, &already_due, RELAY), (None, None));
    let due_rev_before = unit(&app, &already_due, RELAY).recheck.revision;

    cool(&app, spell_since);
    settle_recheck(
        &app,
        &first,
        RELAY,
        RecoveryUnitOutcome::Advanced,
        spell_end,
    );
    assert_eq!(pass(&app, &second, RELAY), scoped(spell_since, spell_since));
    assert_eq!(pass(&app, &first, RELAY), scoped(spell_since, spell_since));
    assert_eq!(
        pass(&app, &overdue, RELAY),
        (None, None),
        "already-overdue periodic full pass must promote to full floor instead of narrowing"
    );
    assert_eq!(
        pass(&app, &older_in_progress, RELAY),
        (Some(older_pos), None),
        "in-progress pass with older position keeps MIN(position, since - skew)"
    );
    assert_eq!(
        pass(&app, &newer_in_progress, RELAY),
        (Some(spell_from), None),
        "in-progress pass with newer position pulls back to since - skew"
    );
    assert_eq!(
        pass(&app, &already_due, RELAY),
        (None, None),
        "already-due full pass preserves full window floor"
    );
    assert_eq!(
        unit(&app, &already_due, RELAY).recheck.revision,
        due_rev_before + 1
    );
    assert_eq!(pass(&app, &second, OTHER), done(spell_since));

    // Completing a scoped pass (both partial progress and completion) clears
    // `position_seconds` while preserving the prior full-pass `completed_at_seconds`.
    let scoped_rev = unit(&app, &second, RELAY).recheck.revision;
    assert!(
        app.record_recovery_recheck(
            &second,
            RELAY,
            scoped_rev,
            spell_from + 60,
            false,
            spell_end
        )
        .unwrap()
    );
    assert_eq!(
        pass(&app, &second, RELAY),
        (Some(spell_from + 60), Some(spell_since)),
        "partial progress on a scoped pass preserves the full-pass completion timestamp"
    );
    assert!(
        app.record_recovery_recheck(&second, RELAY, scoped_rev, 0, true, spell_end + 10)
            .unwrap()
    );
    assert_eq!(
        pass(&app, &second, RELAY),
        done(spell_since),
        "completing a scoped pass restores (None, Some(prior_full_completed)) without postponing the full pass"
    );

    // By contrast, a periodic full pass starting from `(None, Some(T))` that
    // cuts partway clears `completed_at_seconds` to `None`, so finishing it
    // advances `completed_at_seconds` to `now`.
    let periodic_due = spell_since + POLICY.recheck_interval_seconds;
    assert!(
        app.record_recovery_recheck(&second, RELAY, scoped_rev, spell_from, false, periodic_due)
            .unwrap()
    );
    assert_eq!(pass(&app, &second, RELAY), (Some(spell_from), None));
    assert!(
        app.record_recovery_recheck(&second, RELAY, scoped_rev, 0, true, periodic_due + 5)
            .unwrap()
    );
    assert_eq!(pass(&app, &second, RELAY), done(periodic_due + 5));

    // A bare reconnect does not end a long cooldown or mark re-checks due
    // prematurely; the probe answer that follows ends the spell and makes
    // every pass on the relay due from `since - skew` in that same transaction.
    let second_since = periodic_due + 100;
    finished(&app, &second, RELAY, second_since);
    cool(&app, second_since);
    assert_eq!(
        app.record_recovery_relay_reconnected(RELAY, &POLICY, second_since + 3_601)
            .unwrap(),
        Some(second_since),
        "expired cooldown still reports its continuous outage spell until an answer clears it"
    );
    assert_eq!(
        pass(&app, &second, RELAY),
        done(second_since),
        "bare reconnect alone must not end the spell before an answer"
    );
    settle(
        &app,
        &first,
        RELAY,
        RecoveryUnitOutcome::Advanced,
        second_since + 3_601,
    );
    assert_eq!(
        pass(&app, &second, RELAY),
        scoped(second_since, second_since)
    );
}

/// A request that makes a pass due while a quantum runs wins, even when it
/// leaves the pass looking as it did: the quantum's progress, recorded under
/// the revision it began on, is refused, and the pass runs again.
#[test]
fn a_recheck_request_outlives_the_quantum_it_interrupts() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    app.begin_recovery_unit_attempt(&route, RELAY, None, NOW)
        .unwrap();
    let began = unit(&app, &route, RELAY).recheck;
    assert_eq!(
        began,
        RecoveryRecheckPass {
            completed_at_seconds: Some(NOW),
            ..RecoveryRecheckPass::default()
        }
    );
    app.make_recovery_recheck_due(&route, None, None).unwrap();
    let requested = unit(&app, &route, RELAY).recheck;
    assert_eq!(
        (requested.position_seconds, requested.completed_at_seconds),
        (None, None)
    );
    assert!(
        !app.record_recovery_recheck(&route, RELAY, began.revision, 0, true, NOW)
            .unwrap()
    );
    assert!(
        !app.record_recovery_recheck(&route, RELAY, began.revision, NOW - 100, false, NOW)
            .unwrap()
    );
    assert_eq!(unit(&app, &route, RELAY).recheck, requested);
    assert!(
        app.record_recovery_recheck(&route, RELAY, requested.revision, 0, true, NOW)
            .unwrap()
    );
    assert_eq!(
        unit(&app, &route, RELAY).recheck.completed_at_seconds,
        Some(NOW)
    );
}

/// New loss over a parked span earns one probe under the same park: a probe
/// without progress re-parks with the same revision, and progress clears the
/// park. Loss on another route earns nothing.
#[test]
fn new_loss_over_a_park_earns_one_probe() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    owing(&app, &route, NOW - 1_000, (NOW - 1_000, NOW - 501));
    let park = break_unit(&app, &route, NOW).park.unwrap();
    app.uncover_recovery_coverage(&[group(2)], NOW - 800, crate::CopyFloorReason::Loss)
        .unwrap();
    assert!(!unit(&app, &route, RELAY).probe, "another route's loss");
    app.uncover_recovery_coverage(
        std::slice::from_ref(&route),
        NOW - 700,
        crate::CopyFloorReason::Loss,
    )
    .unwrap();
    assert!(unit(&app, &route, RELAY).probe);
    assert_eq!(
        app.recovery_unit_debt(&route, RELAY, NOW).unwrap(),
        vec![range(NOW - 700, NOW)],
        "a probe owes its park and the new loss"
    );
    let reparked = settle(
        &app,
        &route,
        RELAY,
        RecoveryUnitOutcome::NoProgress,
        NOW + 10,
    );
    assert!(!reparked.probe);
    assert_eq!(reparked.park, Some(park), "the notice keeps its identity");
    assert_eq!(
        app.recovery_unit_spans(&route, RELAY).unwrap(),
        vec![RecoveryUnitSpan {
            range: range(NOW - 700, NOW + 10),
            retired: None
        }]
    );
    app.uncover_recovery_coverage(
        std::slice::from_ref(&route),
        NOW - 600,
        crate::CopyFloorReason::Loss,
    )
    .unwrap();
    let cleared = settle(&app, &route, RELAY, RecoveryUnitOutcome::Advanced, NOW + 20);
    assert_eq!(cleared.state, RecoveryUnitState::Active);
    assert_eq!(cleared.park, None);
    assert!(app.recovery_unit_spans(&route, RELAY).unwrap().is_empty());
}

/// One look at the ledger reads every unit's debt as one read per unit
/// does, through each route's goal, parked and probing spans, and a limit
/// below the goal, with each unit's state as its own read finds it.
#[test]
fn one_look_reads_each_units_debt_as_its_own_read_does() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let (probing, parked, no_goal, ahead) = (group(1), group(2), group(3), group(4));
    for route in [&probing, &parked] {
        owing(&app, route, NOW - 1_000, (NOW - 1_000, NOW - 501));
        break_unit(&app, route, NOW);
    }
    app.uncover_recovery_coverage(
        std::slice::from_ref(&probing),
        NOW - 700,
        crate::CopyFloorReason::Loss,
    )
    .unwrap();
    owing(&app, &ahead, NOW - 100, (NOW - 100, NOW - 100));
    let units = [
        (&probing, RELAY, NOW),
        (&probing, OTHER, NOW),
        (&parked, RELAY, NOW),
        (&no_goal, RELAY, NOW),
        (&ahead, RELAY, NOW - 200),
    ];
    let read = app.recovery_unit_debts(&units).unwrap();
    assert_eq!(
        read.iter()
            .map(|(debt, _)| debt.clone())
            .collect::<Vec<_>>(),
        units
            .iter()
            .map(|(route, relay, until)| app.recovery_unit_debt(route, relay, *until).unwrap())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        read[0].0,
        vec![range(NOW - 700, NOW)],
        "a probe owes its park"
    );
    assert!(read[2].0.is_empty(), "a park owes nothing");
    assert!(
        read.iter().map(|(_, unit)| unit.clone()).eq(units
            .iter()
            .map(|(route, relay, _)| app.recovery_unit(route, relay).unwrap())),
        "each unit's state as its own read finds it"
    );
    assert!(read[0].1.as_ref().is_some_and(|unit| unit.probe));
}

/// One look at the ledger counts every unit's covered and retired seconds
/// inside its re-check window, deduplicating overlaps, clipping at both ends,
/// excluding parked spans, and returning zero for empty or inverted windows.
#[test]
fn one_look_reads_each_units_recheck_owed_seconds() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let (mixed, parked_only, untouched) = (group(1), group(2), group(3));

    // `mixed`: retire [NOW - 700, NOW] and cover [NOW - 1_000, NOW - 600],
    // overlapping on [NOW - 700, NOW - 600].
    owing(&app, &mixed, NOW - 1_000, (NOW - 1_000, NOW - 701));
    break_unit(&app, &mixed, NOW);
    app.retire_route_park_as_converted(&mixed);
    cover(&app, &mixed, RELAY, (NOW - 1_000, NOW - 600));

    // `parked_only`: cover only NOW - 300 and park [NOW - 299, NOW].
    owing(&app, &parked_only, NOW - 300, (NOW - 300, NOW - 300));
    break_unit(&app, &parked_only, NOW);

    let queries = [
        (&mixed, RELAY, NOW - 900, NOW - 450),
        (&mixed, RELAY, NOW - 450, NOW - 900),
        (&parked_only, RELAY, NOW - 299, NOW),
        (&parked_only, RELAY, NOW - 300, NOW),
        (&untouched, RELAY, NOW - 1_000, NOW),
    ];
    let counts = app.recovery_recheck_owed_seconds(&queries).unwrap();
    assert_eq!(counts, vec![451, 0, 0, 1, 0]);
    assert!(app.recovery_recheck_owed_seconds(&[]).unwrap().is_empty());
}

/// Loss is per route (mdk#2660 row 9): importing a loss on one route
/// un-covers that route and earns its parked unit a probe, while another
/// route's coverage, goal, unit, spans and debt, and the account's budget,
/// stay as they were. No account-wide revision or pacing couples them.
#[test]
fn a_routed_loss_leaves_other_routes_coverage_and_budgets_alone() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    app.ensure_account_projection("alice").unwrap();
    let (lost, kept) = (group(1), group(2));
    for route in [&lost, &kept] {
        owing(&app, route, NOW - 1_000, (NOW - 1_000, NOW - 501));
        break_unit(&app, route, NOW);
    }
    let usage = app.recovery_account_usage(NOW).unwrap();
    assert_ne!(
        usage,
        RecoveryAccountUsage::default(),
        "the breaks spent budget"
    );
    let standing = |route: &TransportReconciliationRoute| {
        let covered = app
            .recovery_coverage_ranges(route, RELAY)
            .unwrap()
            .into_iter()
            .map(|proved| (proved.range.since_seconds, proved.range.until_seconds))
            .collect::<Vec<_>>();
        (
            unit(&app, route, RELAY),
            app.recovery_unit_spans(route, RELAY).unwrap(),
            app.recovery_unit_debt(route, RELAY, NOW).unwrap(),
            app.recovery_coverage_goal(route).unwrap(),
            covered,
        )
    };
    let kept_before = standing(&kept);

    app.record_account_recovery_loss_routed(
        "alice",
        crate::RecoveryLossCause::Queue,
        41,
        1,
        NOW,
        Some(NOW - 700),
        Some(&[(lost.clone(), NOW - 700)]),
    )
    .unwrap();
    assert!(crate::app::account_recovery::import_loss_for_test(&app, NOW).unwrap());

    assert!(
        unit(&app, &lost, RELAY).probe,
        "the lost route earns a probe"
    );
    assert_eq!(
        app.recovery_unit_debt(&lost, RELAY, NOW).unwrap(),
        vec![range(NOW - 700, NOW)]
    );
    assert!(
        standing(&kept) == kept_before,
        "another route's coverage and unit are untouched"
    );
    assert_eq!(app.recovery_account_usage(NOW).unwrap(), usage);
}

/// A relay added to the route re-arms its broken unit fully; an active unit
/// is left as it is.
#[test]
fn a_relay_added_rearms_its_unit_fully() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    owing(&app, &route, NOW - 1_000, (NOW - 1_000, NOW - 501));
    break_unit(&app, &route, NOW);
    settle(&app, &route, OTHER, RecoveryUnitOutcome::NoProgress, NOW);
    assert!(app.rearm_recovery_unit(&route, RELAY).unwrap());
    assert!(!app.rearm_recovery_unit(&route, OTHER).unwrap());
    let rearmed = unit(&app, &route, RELAY);
    assert_eq!(
        (rearmed.state, rearmed.no_progress, rearmed.park),
        (RecoveryUnitState::Active, 0, None)
    );
    assert_eq!(unit(&app, &route, OTHER).no_progress, 1);
    assert_eq!(
        app.recovery_unit_debt(&route, RELAY, NOW).unwrap(),
        vec![range(NOW - 500, NOW)]
    );
}

/// A known caps read re-arms a broken unit planned with different or unknown
/// caps. An unknown read is never evidence, and neither are the same caps
/// again.
#[test]
fn caps_changes_rearm_and_unknown_reads_do_not() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let (planned, unknown) = (group(1), group(2));
    let caps = RecoveryRelayCaps {
        max_limit: Some(500),
        negentropy: false,
    };
    for _ in 0..POLICY.break_after_no_progress {
        app.begin_recovery_unit_attempt(&planned, RELAY, Some(caps), NOW)
            .unwrap();
        app.settle_recovery_unit(
            &planned,
            RELAY,
            RecoveryUnitOutcome::NoProgress,
            &POLICY,
            NOW,
        )
        .unwrap();
    }
    settle(&app, &unknown, RELAY, RecoveryUnitOutcome::Refused, NOW);
    assert_eq!(app.record_recovery_relay_caps(RELAY, None, NOW).unwrap(), 0);
    assert_eq!(health(&app, RELAY).caps, None);
    assert_eq!(
        app.record_recovery_relay_caps(RELAY, Some(caps), NOW)
            .unwrap(),
        1,
        "only the unit planned without caps"
    );
    assert_eq!(unit(&app, &unknown, RELAY).state, RecoveryUnitState::Active);
    assert_eq!(
        app.record_recovery_relay_caps(RELAY, None, NOW + 1)
            .unwrap(),
        0
    );
    assert_eq!(
        health(&app, RELAY).caps,
        Some(caps),
        "an unknown read keeps the known caps"
    );
    let negentropy = RecoveryRelayCaps {
        negentropy: true,
        ..caps
    };
    assert_eq!(
        app.record_recovery_relay_caps(RELAY, Some(negentropy), NOW + 2)
            .unwrap(),
        1,
        "negentropy support appeared"
    );
    assert_eq!(unit(&app, &planned, RELAY).state, RecoveryUnitState::Active);
}

/// Explicit repair re-arms every broken and retired unit, ends an active
/// unit's backoff, owes every parked and retired span again and makes every
/// re-check due.
#[test]
fn explicit_repair_rearms_everything() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let (parked, retired, backing_off) = (group(1), group(2), group(3));
    for route in [&parked, &retired] {
        owing(&app, route, NOW - 1_000, (NOW - 1_000, NOW - 501));
        break_unit(&app, route, NOW);
        app.record_recovery_recheck(route, RELAY, 0, 0, true, NOW)
            .unwrap();
    }
    app.retire_route_park_as_converted(&retired);
    owing(&app, &backing_off, NOW - 1_000, (NOW - 1_000, NOW - 501));
    let before = settle(
        &app,
        &backing_off,
        RELAY,
        RecoveryUnitOutcome::NoProgress,
        NOW,
    );
    assert!(before.next_attempt_at_seconds > NOW);
    // A rate limit elsewhere cools the relay; the repair leaves the cooldown
    // and the account's budget as they are.
    settle(
        &app,
        &group(4),
        RELAY,
        RecoveryUnitOutcome::RateLimited,
        NOW,
    );
    let (relay_before, usage_before) = (
        health(&app, RELAY),
        app.recovery_account_usage(NOW).unwrap(),
    );
    assert!(relay_before.cooldown.is_some());
    assert_eq!(app.rearm_all_recovery_units().unwrap(), 2);
    assert!(health(&app, RELAY) == relay_before);
    assert_eq!(app.recovery_account_usage(NOW).unwrap(), usage_before);
    let due = unit(&app, &backing_off, RELAY);
    assert_eq!(
        (
            due.state,
            due.no_progress,
            due.backoff_step,
            due.next_attempt_at_seconds
        ),
        (RecoveryUnitState::Active, 0, 0, 0),
        "an active unit backing off is due again"
    );
    for route in [&parked, &retired] {
        let repaired = unit(&app, route, RELAY);
        assert_eq!(
            (repaired.state, repaired.no_progress),
            (RecoveryUnitState::Active, 0)
        );
        assert_eq!(
            repaired.recheck,
            RecoveryRecheckPass {
                revision: 1,
                ..RecoveryRecheckPass::default()
            }
        );
        assert!(app.recovery_unit_spans(route, RELAY).unwrap().is_empty());
        assert_eq!(
            app.recovery_unit_debt(route, RELAY, NOW).unwrap(),
            vec![range(NOW - 500, NOW)]
        );
    }
}

/// The breaker pauses at either cap until enough of the rolling hour has
/// rolled off.
#[test]
fn the_account_breaker_pauses_until_the_hour_rolls() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    let attempts = RecoveryUnitPolicy {
        max_attempts_per_hour: 3,
        ..POLICY
    };
    for minute in 0..3 {
        app.begin_recovery_unit_attempt(&route, RELAY, None, NOW + minute * 60)
            .unwrap();
    }
    let now = NOW + 150;
    assert_eq!(app.recovery_account_usage(now).unwrap().attempts, 3);
    let rolls_off = (NOW / 60 + 1) * 60 + 3_600;
    assert_eq!(
        app.recovery_account_paused_until(&attempts, now).unwrap(),
        Some(rolls_off)
    );
    assert_eq!(
        app.recovery_account_paused_until(&attempts, rolls_off - 1)
            .unwrap(),
        Some(rolls_off)
    );
    assert_eq!(
        app.recovery_account_paused_until(&attempts, rolls_off)
            .unwrap(),
        None
    );
    assert_eq!(app.recovery_account_usage(rolls_off).unwrap().attempts, 2);
    let bytes = RecoveryUnitPolicy {
        max_event_bytes_per_hour: 100,
        ..POLICY
    };
    app.connection
        .with_transaction(|| charge_event_bytes_tx(&*app.lock()?, &route, 100, rolls_off))
        .unwrap();
    assert_eq!(
        app.recovery_account_paused_until(&bytes, rolls_off)
            .unwrap(),
        Some((rolls_off / 60 + 1) * 60 + 3_600),
        "until the bytes' minute rolls off"
    );
}

/// The cursor is the first second of a requested range this relay does not
/// cover, whoever else covers it.
#[test]
fn the_cursor_is_the_first_second_the_relay_leaves_uncovered() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    owing(&app, &route, 100, (100, 199));
    cover(&app, &route, OTHER, (200, 300));
    assert_eq!(
        app.recovery_unit_cursor(&route, RELAY, 100, 300).unwrap(),
        Some(200)
    );
    assert_eq!(
        app.recovery_unit_cursor(&route, RELAY, 150, 199).unwrap(),
        None
    );
    assert_eq!(
        app.recovery_unit_cursor(&route, OTHER, 100, 300).unwrap(),
        Some(100)
    );
}

/// A fence, slicing, re-check progress, parks, relay health and the budget
/// survive closing and reopening the database.
/// Only an answered quantum sets or clears a unit's saturated second: an
/// unanswered quantum, a local failure and a re-arm leave it as it was. A
/// known caps read clears it on a unit planned with other caps, and neither
/// an unknown read nor the same caps again do.
#[test]
fn only_an_answer_or_new_caps_change_saturation() {
    use RecoveryUnitOutcome as Outcome;
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    let caps = RecoveryRelayCaps {
        max_limit: None,
        negentropy: false,
    };
    owing(&app, &route, NOW - 1_000, (NOW - 1_000, NOW - 501));
    let second = Some(NOW - 500);
    let settle = |outcome, saturated| {
        app.begin_recovery_unit_attempt(&route, RELAY, Some(caps), NOW)
            .unwrap();
        app.settle_recovery_unit_saturated(&route, RELAY, outcome, saturated, &POLICY, NOW)
            .unwrap()
            .saturated_second
    };
    assert_eq!(settle(Outcome::NoProgress, second), second);
    assert_eq!(settle(Outcome::Unanswered, None), second);
    assert_eq!(settle(Outcome::LocalFailure, None), second);
    app.rearm_all_recovery_units().unwrap();
    assert_eq!(unit(&app, &route, RELAY).saturated_second, second);
    assert_eq!(settle(Outcome::Advanced, None), None);

    assert_eq!(settle(Outcome::NoProgress, second), second);
    app.record_recovery_relay_caps(RELAY, None, NOW).unwrap();
    app.record_recovery_relay_caps(RELAY, Some(caps), NOW)
        .unwrap();
    assert_eq!(unit(&app, &route, RELAY).saturated_second, second);
    let negentropy = RecoveryRelayCaps {
        negentropy: true,
        ..caps
    };
    app.record_recovery_relay_caps(RELAY, Some(negentropy), NOW)
        .unwrap();
    assert_eq!(unit(&app, &route, RELAY).saturated_second, None);
}

#[test]
fn state_survives_a_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let key = SqlCipherKey::raw([0x5c; 32]);
    let path = dir.path().join("session.sqlite");
    let route = group(1);
    let caps = RecoveryRelayCaps {
        max_limit: Some(500),
        negentropy: true,
    };
    let (dismissed, gone, overtaken) = (group(2), group(3), group(4));
    let (before, relay_before, usage_before, spans_before, remainders_before, highest) = {
        let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let app = storage.app_storage();
        // A remainder the prune parked, below every other route's goal.
        app.widen_recovery_coverage_goals(
            std::slice::from_ref(&overtaken),
            NOW - 3_000,
            crate::CopyFloorReason::Clamp,
        )
        .unwrap();
        app.prune_recovery_coverage(NOW - 2_000, &[(overtaken.clone(), vec![RELAY.to_owned()])])
            .unwrap();
        // A dismissed span and a route-gone span.
        let mut revisions = Vec::new();
        for route in [&dismissed, &gone] {
            owing(&app, route, NOW - 1_000, (NOW - 1_000, NOW - 501));
            revisions.push(break_unit(&app, route, NOW).park.unwrap().revision);
        }
        app.retire_route_park_as_converted(&dismissed);
        app.retire_gone_recovery_units(&gone, None, NOW).unwrap();
        owing(&app, &route, NOW - 1_000, (NOW - 1_000, NOW - 501));
        app.set_recovery_unit_fences(&route, RELAY, &[range(NOW - 1_000, NOW - 900)])
            .unwrap();
        app.record_recovery_unit_slicing(&route, RELAY, 3_600, Some(500))
            .unwrap();
        app.record_recovery_recheck(&route, RELAY, 0, NOW - 400, false, NOW)
            .unwrap();
        app.record_recovery_relay_caps(RELAY, Some(caps), NOW)
            .unwrap();
        for _ in 0..POLICY.break_after_no_progress {
            app.begin_recovery_unit_attempt(&route, RELAY, Some(caps), NOW)
                .unwrap();
            app.settle_recovery_unit_saturated(
                &route,
                RELAY,
                RecoveryUnitOutcome::NoProgress,
                Some(NOW - 500),
                &POLICY,
                NOW,
            )
            .unwrap();
        }
        settle(&app, &route, OTHER, RecoveryUnitOutcome::RateLimited, NOW);
        let remainders = app.recovery_coverage_remainders().unwrap();
        assert_eq!(remainders.len(), 1);
        revisions.push(remainders[0].revision);
        let main = unit(&app, &route, RELAY);
        revisions.push(main.park.unwrap().revision);
        let spans = [&dismissed, &gone].map(|route| app.recovery_unit_spans(route, RELAY).unwrap());
        assert!(spans.iter().all(|spans| !spans.is_empty()));
        let state = (
            main,
            [health(&app, RELAY), health(&app, OTHER)],
            app.recovery_account_usage(NOW).unwrap(),
            spans,
            remainders,
            revisions.into_iter().max().unwrap(),
        );
        storage.close().unwrap();
        state
    };
    let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let app = storage.app_storage();
    let after = unit(&app, &route, RELAY);
    assert!(after == before);
    assert_eq!(
        fences(&app),
        vec![(
            route.clone(),
            RELAY.to_owned(),
            range(NOW - 1_000, NOW - 900)
        )]
    );
    assert_eq!(after.planned_caps, Some(caps));
    assert_eq!(
        (after.slice_width_seconds, after.observed_cap),
        (Some(3_600), Some(500))
    );
    assert_eq!(after.recheck.position_seconds, Some(NOW - 400));
    assert!(matches!(after.state, RecoveryUnitState::Broken(_)));
    assert!([health(&app, RELAY), health(&app, OTHER)] == relay_before);
    assert_eq!(health(&app, RELAY).caps, Some(caps));
    assert_eq!(app.recovery_account_usage(NOW).unwrap(), usage_before);
    assert_eq!(
        [&dismissed, &gone].map(|route| app.recovery_unit_spans(route, RELAY).unwrap()),
        spans_before
    );
    assert!(app.recovery_coverage_remainders().unwrap() == remainders_before);
    // The park counter is durable: a park made now is a new notice.
    let fresh = settle(&app, &group(5), RELAY, RecoveryUnitOutcome::Refused, NOW);
    assert!(fresh.park.unwrap().revision > highest);
    assert_eq!(
        app.recovery_unit_spans(&route, RELAY).unwrap(),
        vec![RecoveryUnitSpan {
            range: range(NOW - 500, NOW),
            retired: None
        }]
    );
}

/// A unit keeps every range it fences, until it drops them; ranges must be
/// ordered and must not overlap.
#[test]
fn fenced_ranges_are_listed_until_their_unit_drops_them() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let (fenced, other) = (group(1), group(2));
    settle(&app, &other, RELAY, RecoveryUnitOutcome::Advanced, NOW);
    let kept = [range(NOW - 30, NOW - 20), range(NOW - 10, NOW - 5)];
    app.set_recovery_unit_fences(&fenced, OTHER, &kept).unwrap();
    assert_eq!(
        fences(&app),
        kept.iter()
            .map(|range| (fenced.clone(), OTHER.to_owned(), *range))
            .collect::<Vec<_>>()
    );
    for refused in [
        vec![range(NOW - 5, NOW - 10)],
        vec![range(NOW - 10, NOW - 5), range(NOW - 30, NOW - 20)],
        vec![range(NOW - 30, NOW - 10), range(NOW - 10, NOW - 5)],
    ] {
        assert!(matches!(
            app.set_recovery_unit_fences(&fenced, OTHER, &refused),
            Err(StorageError::Serialization(message)) if message == "invalid recovery coverage"
        ));
    }
    assert_eq!(fences(&app).len(), 2, "a refused write keeps the ranges");
    app.set_recovery_unit_fences(&fenced, OTHER, &kept[1..])
        .unwrap();
    assert_eq!(fences(&app).len(), 1);
    app.set_recovery_unit_fences(&fenced, OTHER, &[]).unwrap();
    assert!(fences(&app).is_empty());
}

fn fences(
    app: &SqliteAppStorage,
) -> Vec<(TransportReconciliationRoute, String, RecoveryCoverageRange)> {
    app.recovery_unit_fences()
        .unwrap()
        .into_iter()
        .map(|fence| (fence.route, fence.relay, fence.range))
        .collect()
}

fn remainder(
    app: &SqliteAppStorage,
    route: &TransportReconciliationRoute,
) -> Option<RecoveryRouteRemainder> {
    app.recovery_coverage_remainders()
        .unwrap()
        .into_iter()
        .find(|remainder| &remainder.route == route)
}

/// The retention prune trims parked and retired spans at its floor, as it
/// does coverage and goals, so a later re-arm owes exactly what the window
/// still holds. The parked seconds it overtakes join the route's remainder;
/// dismissed ones do not.
#[test]
fn the_retention_prune_trims_spans_at_its_floor() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let (parked, retired) = (group(1), group(2));
    for route in [&parked, &retired] {
        owing(&app, route, NOW - 1_000, (NOW - 1_000, NOW - 501));
        break_unit(&app, route, NOW);
    }
    app.retire_route_park_as_converted(&retired);
    app.set_recovery_unit_fences(
        &parked,
        OTHER,
        &[range(NOW - 900, NOW - 201), range(NOW - 200, NOW - 100)],
    )
    .unwrap();
    let routes = [
        (parked.clone(), vec![RELAY.to_owned()]),
        (retired.clone(), vec![RELAY.to_owned()]),
    ];
    app.prune_recovery_coverage(NOW - 200, &routes).unwrap();
    assert_eq!(
        fences(&app),
        vec![(
            parked.clone(),
            OTHER.to_owned(),
            range(NOW - 200, NOW - 100)
        )],
        "a fenced range wholly below the floor goes"
    );
    assert_eq!(
        remainder(&app, &parked).unwrap().range,
        range(NOW - 500, NOW - 201)
    );
    assert!(remainder(&app, &retired).is_none());
    assert_eq!(
        app.recovery_unit_spans(&parked, RELAY).unwrap(),
        vec![RecoveryUnitSpan {
            range: range(NOW - 200, NOW),
            retired: None
        }]
    );
    assert_eq!(
        app.recovery_unit_spans(&retired, RELAY).unwrap(),
        vec![RecoveryUnitSpan {
            range: range(NOW - 200, NOW),
            retired: Some(RecoverySpanRetirement::Dismissed),
        }]
    );
    assert_eq!(app.rearm_all_recovery_units().unwrap(), 2);
    for route in [&parked, &retired] {
        assert_eq!(
            app.recovery_unit_debt(route, RELAY, NOW).unwrap(),
            vec![range(NOW - 200, NOW)],
            "repair owes the window's part of every span"
        );
    }
    app.prune_recovery_coverage(NOW + 1, &routes).unwrap();
    for route in [&parked, &retired] {
        assert!(app.recovery_unit_spans(route, RELAY).unwrap().is_empty());
    }
    assert_eq!(
        remainder(&app, &parked).unwrap().range,
        range(NOW - 500, NOW)
    );
    assert_eq!(
        remainder(&app, &retired).unwrap().range,
        range(NOW - 200, NOW),
        "repair made the dismissed span owed again"
    );
}

/// The prune parks, before raising a goal, what any certifying relay still
/// owes below the floor: one range per route, from the earliest to the latest
/// such second, under one revision however often it widens. A route the
/// caller leaves out, or one every relay covers, parks nothing.
#[test]
fn the_retention_prune_parks_overtaken_debt() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let (owed, covered, left_out, bare) = (group(1), group(2), group(3), group(4));
    for route in [&owed, &covered, &left_out, &bare] {
        app.widen_recovery_coverage_goals(
            std::slice::from_ref(route),
            NOW - 1_000,
            crate::CopyFloorReason::Clamp,
        )
        .unwrap();
    }
    cover(&app, &owed, RELAY, (NOW - 1_000, NOW - 701));
    cover(&app, &owed, RELAY, (NOW - 600, NOW));
    cover(&app, &owed, OTHER, (NOW - 1_000, NOW - 801));
    cover(&app, &owed, OTHER, (NOW - 700, NOW));
    cover(&app, &covered, RELAY, (NOW - 1_000, NOW));
    let both = vec![RELAY.to_owned(), OTHER.to_owned()];
    let routes = [
        (owed.clone(), both.clone()),
        (covered.clone(), vec![RELAY.to_owned()]),
        (bare.clone(), Vec::new()),
    ];
    app.prune_recovery_coverage(NOW - 500, &routes).unwrap();
    let first = remainder(&app, &owed).unwrap();
    assert_eq!(first.range, range(NOW - 800, NOW - 601));
    assert!(first.parked_at_seconds >= NOW, "parked when the prune ran");
    assert!(first.revision > 0);
    assert!(remainder(&app, &covered).is_none());
    assert!(remainder(&app, &left_out).is_none());
    assert_eq!(
        remainder(&app, &bare).unwrap().range,
        range(NOW - 1_000, NOW - 501),
        "a route no relay certifies owes all of it"
    );
    assert_eq!(app.recovery_coverage_goal(&owed).unwrap(), Some(NOW - 500));

    // Coverage the prune keeps parks nothing more; new loss above it does.
    app.prune_recovery_coverage(NOW - 400, &routes).unwrap();
    assert!(remainder(&app, &owed).unwrap() == first);
    app.uncover_recovery_coverage(
        std::slice::from_ref(&owed),
        NOW - 450,
        crate::CopyFloorReason::Loss,
    )
    .unwrap();
    app.prune_recovery_coverage(NOW - 300, &routes).unwrap();
    let widened = remainder(&app, &owed).unwrap();
    assert_eq!(widened.range, range(NOW - 800, NOW - 301));
    assert_eq!(widened.revision, first.revision);
}

/// Loss from below the window, or from an unknown bound, owes the window and
/// parks the rest at the next prune.
#[test]
fn loss_below_the_window_parks_the_rest() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let (known, unknown) = (group(1), group(2));
    for route in [&known, &unknown] {
        owing(&app, route, NOW - 500, (NOW - 500, NOW));
    }
    app.uncover_recovery_coverage(
        std::slice::from_ref(&known),
        NOW - 2_000,
        crate::CopyFloorReason::Loss,
    )
    .unwrap();
    app.uncover_recovery_coverage(
        std::slice::from_ref(&unknown),
        0,
        crate::CopyFloorReason::Loss,
    )
    .unwrap();
    let routes = [
        (known.clone(), vec![RELAY.to_owned()]),
        (unknown.clone(), vec![RELAY.to_owned()]),
    ];
    app.prune_recovery_coverage(NOW - 500, &routes).unwrap();
    assert_eq!(
        remainder(&app, &known).unwrap().range,
        range(NOW - 2_000, NOW - 501)
    );
    assert_eq!(
        remainder(&app, &unknown).unwrap().range,
        range(0, NOW - 501)
    );
    for route in [&known, &unknown] {
        assert_eq!(
            app.recovery_unit_debt(route, RELAY, NOW).unwrap(),
            vec![range(NOW - 500, NOW)]
        );
    }
}

/// Nothing below the retention window is owed, so releasing an event from
/// there reopens no dismissed span and breaks no retired unit. (`NOW` is far
/// below the real window.)
#[test]
fn a_release_below_the_window_reopens_no_span() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    owing(&app, &route, NOW - 1_000, (NOW - 1_000, NOW - 501));
    break_unit(&app, &route, NOW);
    app.retire_route_park_as_converted(&route);
    let retired = app.recovery_unit_spans(&route, RELAY).unwrap();
    storage
        .connection
        .with_transaction(|| {
            crate::app::recovery_coverage::uncover_second_tx(&*storage.lock()?, &route, NOW - 300)
        })
        .unwrap();
    assert!(matches!(
        unit(&app, &route, RELAY).state,
        RecoveryUnitState::Retired
    ));
    assert!(app.recovery_unit_spans(&route, RELAY).unwrap() == retired);
    assert_eq!(
        app.recovery_coverage_goal(&route).unwrap(),
        Some(NOW - 1_000)
    );
}

/// A prune settles each route below its floor. Widening a goal back below
/// it, as the report does for pending loss every time, parks nothing twice:
/// not history that was covered before the prune dropped its coverage, and
/// not a remainder that was dismissed. Only new loss reopens it.
#[test]
fn a_goal_widened_back_below_the_settled_floor_parks_nothing_twice() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let (partial, covered) = (group(1), group(2));
    for route in [&partial, &covered] {
        app.uncover_recovery_coverage(
            std::slice::from_ref(route),
            NOW - 1_000,
            crate::CopyFloorReason::Loss,
        )
        .unwrap();
    }
    cover(&app, &partial, RELAY, (NOW - 1_000, NOW - 801));
    cover(&app, &partial, RELAY, (NOW - 600, NOW));
    cover(&app, &covered, RELAY, (NOW - 1_000, NOW));
    let routes = [
        (partial.clone(), vec![RELAY.to_owned()]),
        (covered.clone(), vec![RELAY.to_owned()]),
    ];
    app.prune_recovery_coverage(NOW - 500, &routes).unwrap();
    let first = remainder(&app, &partial).unwrap();
    assert_eq!(first.range, range(NOW - 800, NOW - 601));
    assert!(remainder(&app, &covered).is_none());

    // The report restores the pending loss's goal before every prune.
    for floor in [NOW - 500, NOW - 400] {
        app.widen_recovery_coverage_goals(
            &[partial.clone(), covered.clone()],
            NOW - 1_000,
            crate::CopyFloorReason::Clamp,
        )
        .unwrap();
        app.prune_recovery_coverage(floor, &routes).unwrap();
        assert!(remainder(&app, &partial).unwrap() == first);
        assert!(
            remainder(&app, &covered).is_none(),
            "covered before the prune"
        );
    }

    app.retire_route_park_as_converted(&partial);
    app.widen_recovery_coverage_goals(
        std::slice::from_ref(&partial),
        NOW - 1_000,
        crate::CopyFloorReason::Clamp,
    )
    .unwrap();
    app.prune_recovery_coverage(NOW - 400, &routes).unwrap();
    assert!(remainder(&app, &partial).is_none(), "a dismissal sticks");

    // New loss from below the settled floor parks again, under a new notice.
    app.uncover_recovery_coverage(
        std::slice::from_ref(&partial),
        NOW - 900,
        crate::CopyFloorReason::Loss,
    )
    .unwrap();
    app.prune_recovery_coverage(NOW - 400, &routes).unwrap();
    let reopened = remainder(&app, &partial).unwrap();
    assert_eq!(reopened.range, range(NOW - 900, NOW - 401));
    assert!(reopened.revision > first.revision);
}

/// A prune settles a route it was not given too: what it owed below the floor
/// is dropped once, and widening its goal back later parks none of it.
#[test]
fn a_route_left_out_stays_settled_when_its_goal_widens_back() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    app.uncover_recovery_coverage(
        std::slice::from_ref(&route),
        NOW - 1_000,
        crate::CopyFloorReason::Loss,
    )
    .unwrap();
    cover(&app, &route, RELAY, (NOW - 1_000, NOW));
    app.prune_recovery_coverage(NOW - 500, &[]).unwrap();
    app.widen_recovery_coverage_goals(
        std::slice::from_ref(&route),
        NOW - 1_000,
        crate::CopyFloorReason::Clamp,
    )
    .unwrap();
    app.prune_recovery_coverage(NOW - 500, &[(route.clone(), vec![RELAY.to_owned()])])
        .unwrap();
    assert!(remainder(&app, &route).is_none());
}

/// Any coverage write on the unit's relay trims its spans, and covering the
/// last parked part re-arms a broken unit and ends its notice.
#[test]
fn covering_the_whole_park_rearms_the_unit() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    owing(&app, &route, NOW - 1_000, (NOW - 1_000, NOW - 501));
    break_unit(&app, &route, NOW);
    cover(&app, &route, OTHER, (NOW - 500, NOW));
    assert!(
        matches!(
            unit(&app, &route, RELAY).state,
            RecoveryUnitState::Broken(_)
        ),
        "another relay's coverage proves nothing here"
    );
    cover(&app, &route, RELAY, (NOW - 500, NOW - 300));
    assert_eq!(
        app.recovery_unit_spans(&route, RELAY).unwrap(),
        vec![RecoveryUnitSpan {
            range: range(NOW - 299, NOW),
            retired: None
        }]
    );
    assert_eq!(app.parked_recovery_routes().unwrap().len(), 1);
    cover(&app, &route, RELAY, (NOW - 299, NOW));
    let rearmed = unit(&app, &route, RELAY);
    assert_eq!(
        (rearmed.state, rearmed.park),
        (RecoveryUnitState::Active, None)
    );
    assert!(app.recovery_unit_spans(&route, RELAY).unwrap().is_empty());
    assert!(app.parked_recovery_routes().unwrap().is_empty());
}

/// A retired unit's remaining debt is served like an active unit's, with a
/// fresh budget: it backs off, and progress makes it active, while its
/// retired spans stay retired.
#[test]
fn a_retired_unit_is_served_like_an_active_one() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    owing(&app, &route, NOW - 1_000, (NOW - 1_000, NOW - 501));
    let revision = break_unit(&app, &route, NOW).park.unwrap().revision;
    app.retire_route_park_as_converted(&route);
    let retired = unit(&app, &route, RELAY);
    assert_eq!((retired.no_progress, retired.backoff_step), (0, 0));
    assert_eq!(
        app.recovery_unit_debt(&route, RELAY, NOW + 100).unwrap(),
        vec![range(NOW + 1, NOW + 100)],
        "newer seconds are owed"
    );
    let backing_off = settle(
        &app,
        &route,
        RELAY,
        RecoveryUnitOutcome::NoProgress,
        NOW + 100,
    );
    assert_eq!(backing_off.state, RecoveryUnitState::Retired);
    assert_eq!(
        (backing_off.no_progress, backing_off.next_attempt_at_seconds),
        (1, NOW + 130)
    );
    let advanced = settle(
        &app,
        &route,
        RELAY,
        RecoveryUnitOutcome::Advanced,
        NOW + 130,
    );
    assert_eq!(advanced.state, RecoveryUnitState::Active);
    assert_eq!(
        app.recovery_unit_spans(&route, RELAY).unwrap(),
        vec![RecoveryUnitSpan {
            range: range(NOW - 500, NOW),
            retired: Some(RecoverySpanRetirement::Dismissed),
        }]
    );
    let broken = break_unit(&app, &route, NOW + 200);
    assert!(broken.park.unwrap().revision > revision, "a new notice");
    assert_eq!(
        app.recovery_unit_spans(&route, RELAY).unwrap(),
        vec![
            RecoveryUnitSpan {
                range: range(NOW - 500, NOW),
                retired: Some(RecoverySpanRetirement::Dismissed),
            },
            RecoveryUnitSpan {
                range: range(NOW + 1, NOW + 200),
                retired: None
            },
        ]
    );
}

/// New loss inside a retired span reopens it whatever the unit's state: an
/// active unit owes it as ordinary debt, and a broken one adds it to its park
/// and earns a probe.
#[test]
fn new_loss_reopens_retired_spans_in_any_state() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let (active, broken, retired) = (group(1), group(2), group(3));
    for route in [&active, &broken] {
        owing(&app, route, NOW - 1_000, (NOW - 1_000, NOW - 501));
        break_unit(&app, route, NOW);
        app.retire_route_park_as_converted(route);
        settle(&app, route, RELAY, RecoveryUnitOutcome::Advanced, NOW + 10);
    }
    owing(&app, &retired, NOW - 1_000, (NOW - 1_000, NOW - 501));
    let dismissed = break_unit(&app, &retired, NOW).park.unwrap().revision;
    app.retire_route_park_as_converted(&retired);
    let revision = break_unit(&app, &broken, NOW + 20).park.unwrap().revision;
    for route in [&active, &broken, &retired] {
        app.uncover_recovery_coverage(
            std::slice::from_ref(route),
            NOW - 300,
            crate::CopyFloorReason::Loss,
        )
        .unwrap();
    }
    let still_active = unit(&app, &active, RELAY);
    assert_eq!(still_active.state, RecoveryUnitState::Active);
    assert_eq!(
        app.recovery_unit_debt(&active, RELAY, NOW).unwrap(),
        vec![range(NOW - 300, NOW)],
        "the reopened seconds are ordinary debt"
    );
    let probing = unit(&app, &broken, RELAY);
    assert!(probing.probe);
    assert_eq!(probing.park.unwrap().revision, revision);
    assert_eq!(
        app.recovery_unit_spans(&broken, RELAY).unwrap(),
        vec![
            RecoveryUnitSpan {
                range: range(NOW - 500, NOW - 301),
                retired: Some(RecoverySpanRetirement::Dismissed),
            },
            RecoveryUnitSpan {
                range: range(NOW - 300, NOW + 20),
                retired: None,
            },
        ],
        "the reopened seconds join the park"
    );
    // On a retired unit the reopened part parks under a new notice, with one
    // probe; the rest stays retired.
    let reopened = unit(&app, &retired, RELAY);
    assert_eq!(
        reopened.state,
        RecoveryUnitState::Broken(RecoveryUnitBreak::NoProgress)
    );
    assert!(reopened.probe);
    assert!(reopened.park.unwrap().revision > dismissed, "a new park");
    assert_eq!(
        app.recovery_unit_spans(&retired, RELAY).unwrap(),
        vec![
            RecoveryUnitSpan {
                range: range(NOW - 500, NOW - 301),
                retired: Some(RecoverySpanRetirement::Dismissed),
            },
            RecoveryUnitSpan {
                range: range(NOW - 300, NOW),
                retired: None,
            },
        ]
    );
    assert_eq!(
        app.recovery_unit_debt(&retired, RELAY, NOW).unwrap(),
        vec![range(NOW - 300, NOW)]
    );
}

/// A failed or refused probe re-parks under the same revision, keeping its
/// park and adding what else is owed now.
#[test]
fn a_failed_probe_re_parks_under_the_same_revision() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    for (byte, outcome) in [
        (1, RecoveryUnitOutcome::NoProgress),
        (2, RecoveryUnitOutcome::Refused),
    ] {
        let route = group(byte);
        owing(&app, &route, NOW - 1_000, (NOW - 1_000, NOW - 501));
        let park = break_unit(&app, &route, NOW).park.unwrap();
        app.uncover_recovery_coverage(
            std::slice::from_ref(&route),
            NOW - 100,
            crate::CopyFloorReason::Loss,
        )
        .unwrap();
        assert!(unit(&app, &route, RELAY).probe);
        let reparked = settle(&app, &route, RELAY, outcome, NOW + 10);
        assert!(!reparked.probe);
        assert_eq!(reparked.park, Some(park), "the same revision");
        assert_eq!(
            app.recovery_unit_spans(&route, RELAY).unwrap(),
            vec![RecoveryUnitSpan {
                range: range(NOW - 500, NOW + 10),
                retired: None
            }]
        );
    }
}

/// A broken unit probes on a timer, not only on new evidence: a new park's
/// first probe falls due after the policy's base, each probe that fails
/// re-parks under the same revision and doubles the wait up to the cap, and
/// one that advances re-arms the unit (mdk#3308).
#[test]
fn a_broken_unit_probes_on_a_growing_interval() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    owing(&app, &route, NOW - 1_000, (NOW - 1_000, NOW - 501));
    let broken = settle(&app, &route, RELAY, RecoveryUnitOutcome::Refused, NOW);
    let park = broken.park.unwrap();
    let base = POLICY.probe_base_seconds;
    assert_eq!(
        (broken.probe, broken.next_attempt_at_seconds),
        (false, NOW + base)
    );
    assert!(
        app.recovery_unit_debt(&route, RELAY, NOW)
            .unwrap()
            .is_empty(),
        "the park is not owed between probes"
    );

    let mut at = NOW + base;
    let mut waits = Vec::new();
    for outcome in [
        RecoveryUnitOutcome::Refused,
        RecoveryUnitOutcome::NoProgress,
        RecoveryUnitOutcome::Refused,
        RecoveryUnitOutcome::Refused,
        RecoveryUnitOutcome::Refused,
        RecoveryUnitOutcome::Refused,
    ] {
        assert_eq!(
            app.arm_due_recovery_probes(at - 1, POLICY.max_broken_probes)
                .unwrap(),
            0,
            "early"
        );
        assert_eq!(
            app.arm_due_recovery_probes(at, POLICY.max_broken_probes)
                .unwrap(),
            1
        );
        assert!(unit(&app, &route, RELAY).probe);
        assert_eq!(
            app.recovery_unit_debt(&route, RELAY, at).unwrap(),
            vec![range(NOW - 500, at)],
            "a probe owes the park"
        );
        let reparked = settle(&app, &route, RELAY, outcome, at);
        assert!(!reparked.probe);
        assert_eq!(reparked.park, Some(park), "{outcome:?} kept the revision");
        waits.push(reparked.next_attempt_at_seconds - at);
        at = reparked.next_attempt_at_seconds;
    }
    assert_eq!(
        waits,
        [2, 4, 8, 16, 24, 24].map(|hours| hours * 3_600),
        "doubling from the base to the cap"
    );

    assert_eq!(
        app.arm_due_recovery_probes(at, POLICY.max_broken_probes)
            .unwrap(),
        1
    );
    let rearmed = settle(&app, &route, RELAY, RecoveryUnitOutcome::Advanced, at);
    assert_eq!(
        (
            rearmed.state,
            rearmed.park,
            rearmed.backoff_step,
            rearmed.next_attempt_at_seconds
        ),
        (RecoveryUnitState::Active, None, 0, 0)
    );
}

/// Arming touches only broken units whose probe time has passed and that do
/// not already hold a probe: an active unit backing off, a broken unit not
/// yet due and one probing for new loss are left as they are.
#[test]
fn arming_probes_touches_only_due_broken_units() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let (due, early, probing, active) = (group(1), group(2), group(3), group(4));
    for route in [&due, &early, &probing, &active] {
        owing(&app, route, NOW - 1_000, (NOW - 1_000, NOW - 501));
    }
    let base = POLICY.probe_base_seconds;
    settle(&app, &due, RELAY, RecoveryUnitOutcome::Refused, NOW);
    settle(&app, &early, RELAY, RecoveryUnitOutcome::Refused, NOW + 1);
    settle(&app, &probing, RELAY, RecoveryUnitOutcome::Refused, NOW);
    app.uncover_recovery_coverage(
        std::slice::from_ref(&probing),
        NOW - 100,
        crate::CopyFloorReason::Loss,
    )
    .unwrap();
    assert!(unit(&app, &probing, RELAY).probe, "new loss earned a probe");
    settle(&app, &active, RELAY, RecoveryUnitOutcome::NoProgress, NOW);
    assert!(unit(&app, &active, RELAY).next_attempt_at_seconds <= NOW + base);

    assert_eq!(
        app.arm_due_recovery_probes(NOW + base, POLICY.max_broken_probes)
            .unwrap(),
        1
    );
    assert!(unit(&app, &due, RELAY).probe);
    assert!(!unit(&app, &early, RELAY).probe);
    assert!(!unit(&app, &active, RELAY).probe);
    assert_eq!(
        app.pending_recovery_probes(POLICY.max_broken_probes)
            .unwrap()
            .into_iter()
            .map(|unit| (unit.route, unit.next_attempt_at_seconds))
            .collect::<Vec<_>>(),
        vec![(early, NOW + 1 + base)]
    );
}

/// A preempted (`Unanswered`) or locally failed (`LocalFailure`) probe keeps
/// its allowance and backoff step intact, while a failed network probe
/// (`Unreachable` or `RateLimited`) updates relay health and re-parks under
/// the same park revision so permanently offline or rate-limiting relays still
/// reach `max_broken_probes`.
#[test]
fn an_unanswered_probe_keeps_its_allowance() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    owing(&app, &route, NOW - 1_000, (NOW - 1_000, NOW - 501));
    let park = break_unit(&app, &route, NOW).park;
    app.uncover_recovery_coverage(
        std::slice::from_ref(&route),
        NOW - 700,
        crate::CopyFloorReason::Loss,
    )
    .unwrap();
    let unanswered = settle(
        &app,
        &route,
        RELAY,
        RecoveryUnitOutcome::Unanswered,
        NOW + 10,
    );
    assert!(unanswered.probe);
    assert_eq!(unanswered.backoff_step, 1);
    assert_eq!(unanswered.park, park);

    let local_fail = settle(
        &app,
        &route,
        RELAY,
        RecoveryUnitOutcome::LocalFailure,
        NOW + 15,
    );
    assert!(local_fail.probe);
    assert_eq!(local_fail.backoff_step, 1);

    let unreachable = settle(
        &app,
        &route,
        RELAY,
        RecoveryUnitOutcome::Unreachable,
        NOW + 20,
    );
    assert!(!unreachable.probe);
    assert_eq!(unreachable.backoff_step, 2);
    assert_eq!(unreachable.park, park);
    assert_eq!(
        unreachable.next_attempt_at_seconds,
        NOW + 20 + 2 * POLICY.probe_base_seconds
    );
    assert_eq!(health(&app, RELAY).unreachable_streak, 1);

    // Re-arm the next timed probe and verify `RateLimited` cools the relay and
    // re-parks under the same revision.
    let next_due = unreachable.next_attempt_at_seconds;
    assert_eq!(
        app.arm_due_recovery_probes(next_due, POLICY.max_broken_probes)
            .unwrap(),
        1
    );
    let limited = settle(
        &app,
        &route,
        RELAY,
        RecoveryUnitOutcome::RateLimited,
        next_due,
    );
    assert!(!limited.probe);
    assert_eq!(limited.backoff_step, 3);
    assert_eq!(limited.park, park);
    assert!(health(&app, RELAY).cooldown.is_some());
}

/// A zero cap holds the account with nothing spent, and the pause never
/// ends.
#[test]
fn a_zero_cap_pauses_without_end() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    for policy in [
        RecoveryUnitPolicy {
            max_attempts_per_hour: 0,
            ..POLICY
        },
        RecoveryUnitPolicy {
            max_event_bytes_per_hour: 0,
            ..POLICY
        },
    ] {
        assert_eq!(
            app.recovery_account_paused_until(&policy, NOW).unwrap(),
            Some(u64::MAX)
        );
    }
    app.begin_recovery_unit_attempt(&group(1), RELAY, None, NOW)
        .unwrap();
    let zero = RecoveryUnitPolicy {
        max_attempts_per_hour: 0,
        ..POLICY
    };
    assert_eq!(
        app.recovery_account_paused_until(&zero, NOW).unwrap(),
        Some(u64::MAX)
    );
}

/// Nothing owed resets a retired unit's backoff but leaves it retired, so
/// newer loss inside its retired span still opens a new notice.
#[test]
fn nothing_owed_keeps_a_retired_unit_retired() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    owing(&app, &route, NOW - 1_000, (NOW - 1_000, NOW - 501));
    let revision = break_unit(&app, &route, NOW).park.unwrap().revision;
    app.retire_route_park_as_converted(&route);
    settle(
        &app,
        &route,
        RELAY,
        RecoveryUnitOutcome::NoProgress,
        NOW + 10,
    );
    let owed_nothing = settle(
        &app,
        &route,
        RELAY,
        RecoveryUnitOutcome::NothingOwed,
        NOW + 20,
    );
    assert_eq!(owed_nothing.state, RecoveryUnitState::Retired);
    assert_eq!(
        (
            owed_nothing.no_progress,
            owed_nothing.next_attempt_at_seconds
        ),
        (0, 0)
    );
    app.uncover_recovery_coverage(
        std::slice::from_ref(&route),
        NOW - 300,
        crate::CopyFloorReason::Loss,
    )
    .unwrap();
    let reopened = unit(&app, &route, RELAY);
    assert!(matches!(reopened.state, RecoveryUnitState::Broken(_)) && reopened.probe);
    assert!(reopened.park.unwrap().revision > revision, "a new notice");
}

/// A granted probe is due at once, not after a backoff from before.
#[test]
fn a_granted_probe_does_not_wait_out_an_old_backoff() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let (broken, retired) = (group(1), group(2));
    for route in [&broken, &retired] {
        owing(&app, route, NOW - 1_000, (NOW - 1_000, NOW - 501));
    }
    break_unit(&app, &broken, NOW);
    settle(&app, &broken, RELAY, RecoveryUnitOutcome::Unreachable, NOW);
    assert_eq!(unit(&app, &broken, RELAY).next_attempt_at_seconds, NOW + 30);
    break_unit(&app, &retired, NOW);
    app.retire_route_park_as_converted(&retired);
    settle(&app, &retired, RELAY, RecoveryUnitOutcome::NoProgress, NOW);
    assert_eq!(
        unit(&app, &retired, RELAY).next_attempt_at_seconds,
        NOW + 30
    );
    for route in [&broken, &retired] {
        app.uncover_recovery_coverage(
            std::slice::from_ref(route),
            NOW - 700,
            crate::CopyFloorReason::Loss,
        )
        .unwrap();
        let probing = unit(&app, route, RELAY);
        assert!(probing.probe);
        assert_eq!(probing.next_attempt_at_seconds, 0);
    }
}

fn settle_recheck(
    app: &SqliteAppStorage,
    route: &TransportReconciliationRoute,
    relay: &str,
    outcome: RecoveryUnitOutcome,
    now: u64,
) {
    app.begin_recovery_unit_attempt(route, relay, None, now)
        .unwrap();
    app.settle_recovery_recheck(route, relay, outcome, &POLICY, now)
        .unwrap();
}

/// A re-check reads ranges the unit does not owe: no outcome touches the
/// unit's backoff, budget or park, while the relay and the account see it as
/// they see any quantum.
#[test]
fn a_recheck_never_touches_the_units_retry_state() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    settle(&app, &route, RELAY, RecoveryUnitOutcome::NoProgress, NOW);
    let before = unit(&app, &route, RELAY);
    for outcome in [
        RecoveryUnitOutcome::NoProgress,
        RecoveryUnitOutcome::Advanced,
        RecoveryUnitOutcome::Refused,
        RecoveryUnitOutcome::NothingOwed,
    ] {
        settle_recheck(&app, &route, RELAY, outcome, NOW + 10);
    }
    let after = unit(&app, &route, RELAY);
    assert_eq!(after.state, RecoveryUnitState::Active);
    assert_eq!(
        (
            after.no_progress,
            after.backoff_step,
            after.next_attempt_at_seconds
        ),
        (
            before.no_progress,
            before.backoff_step,
            before.next_attempt_at_seconds
        )
    );
    // NothingOwed was refunded; the other three stay charged.
    assert_eq!(app.recovery_account_usage(NOW + 10).unwrap().attempts, 4);

    for _ in 0..POLICY.cooldown_after_unreachable {
        settle_recheck(
            &app,
            &route,
            RELAY,
            RecoveryUnitOutcome::Unreachable,
            NOW + 20,
        );
    }
    assert!(health(&app, RELAY).cooldown.is_some());
    assert_eq!(
        unit(&app, &route, RELAY).next_attempt_at_seconds,
        before.next_attempt_at_seconds
    );
    settle_recheck(
        &app,
        &route,
        OTHER,
        RecoveryUnitOutcome::RateLimited,
        NOW + 20,
    );
    assert!(health(&app, OTHER).cooldown.is_some());
    settle_recheck(
        &app,
        &route,
        RELAY,
        RecoveryUnitOutcome::NoProgress,
        NOW + 30,
    );
    assert_eq!(health(&app, RELAY).unreachable_streak, 0);
    assert_eq!(health(&app, RELAY).cooldown, None);
}

/// An epoch gap's bound never narrows a pass that is due or running: it only
/// moves a finished (or freshly seeded) unit's next pass to start at the bound.
#[test]
fn an_epoch_gap_keeps_what_a_due_pass_would_check() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let due_full = group(1);
    let running = group(2);
    let finished = group(3);
    let seeded = group(4);
    for route in [&due_full, &running, &finished, &seeded] {
        app.begin_recovery_unit_attempt(route, RELAY, None, NOW)
            .unwrap();
    }
    // `due_full` is explicitly armed as an already-due full pass (`None, None`).
    app.make_recovery_recheck_due(&due_full, Some(RELAY), None)
        .unwrap();
    app.record_recovery_recheck(&running, RELAY, 0, NOW - 400, false, NOW)
        .unwrap();
    app.record_recovery_recheck(&finished, RELAY, 0, 0, true, NOW)
        .unwrap();
    for route in [&due_full, &running, &finished, &seeded] {
        app.make_recovery_recheck_due(route, None, Some(NOW - 200))
            .unwrap();
    }
    let pass = |route| unit(&app, route, RELAY).recheck;
    assert_eq!(
        pass(&due_full),
        RecoveryRecheckPass {
            revision: 2,
            ..RecoveryRecheckPass::default()
        }
    );
    assert_eq!(
        pass(&running),
        RecoveryRecheckPass {
            position_seconds: Some(NOW - 400),
            completed_at_seconds: None,
            revision: 1,
        }
    );
    assert_eq!(
        pass(&finished),
        RecoveryRecheckPass {
            position_seconds: Some(NOW - 200),
            completed_at_seconds: Some(NOW),
            revision: 1,
        }
    );
    assert_eq!(
        pass(&seeded),
        RecoveryRecheckPass {
            position_seconds: Some(NOW - 200),
            completed_at_seconds: Some(NOW),
            revision: 1,
        }
    );
    // An earlier bound reaches further back while preserving `completed_at_seconds`;
    // no bound clears both and starts a full pass from the floor.
    app.make_recovery_recheck_due(&finished, Some(RELAY), Some(NOW - 300))
        .unwrap();
    assert_eq!(
        (
            pass(&finished).position_seconds,
            pass(&finished).completed_at_seconds
        ),
        (Some(NOW - 300), Some(NOW))
    );
    app.make_recovery_recheck_due(&finished, Some(RELAY), None)
        .unwrap();
    assert_eq!(
        pass(&finished),
        RecoveryRecheckPass {
            revision: 3,
            ..RecoveryRecheckPass::default()
        }
    );
}

fn gone(range: RecoveryCoverageRange) -> RecoveryUnitSpan {
    RecoveryUnitSpan {
        range,
        retired: Some(RecoverySpanRetirement::RouteGone),
    }
}

/// A relay that left a route retires what it parked, retired and still owes
/// there as route gone: its notice ends, nothing is owed, and another relay
/// of the route is left as it is.
#[test]
fn a_gone_relay_retires_what_it_owes_and_parks() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    owing(&app, &route, NOW - 1_000, (NOW - 1_000, NOW - 701));
    break_unit(&app, &route, NOW - 600);
    app.retire_route_park_as_converted(&route);
    break_unit(&app, &route, NOW - 100);
    settle(&app, &route, OTHER, RecoveryUnitOutcome::NoProgress, NOW);
    app.set_recovery_unit_fences(&route, RELAY, &[range(NOW - 50, NOW - 40)])
        .unwrap();
    assert_eq!(app.parked_recovery_routes().unwrap().len(), 1);

    assert_eq!(
        app.retire_gone_recovery_units(&route, Some(&[RELAY.to_owned()]), NOW)
            .unwrap(),
        1
    );

    let retired = unit(&app, &route, RELAY);
    assert_eq!(
        (
            retired.state,
            retired.no_progress,
            retired.park,
            retired.probe
        ),
        (RecoveryUnitState::Retired, 0, None, false)
    );
    assert_eq!(
        app.recovery_unit_spans(&route, RELAY).unwrap(),
        vec![gone(range(NOW - 700, NOW))]
    );
    assert_eq!(app.recovery_unit_debt(&route, RELAY, NOW).unwrap(), []);
    assert!(app.parked_recovery_routes().unwrap().is_empty());
    assert!(fences(&app).is_empty());
    assert_eq!(unit(&app, &route, OTHER).no_progress, 1);
}

/// A settlement retried after a later write failed retires a gone relay
/// again, newly owed seconds included, without counting the unit twice.
#[test]
fn retiring_a_gone_relay_again_counts_nothing() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    owing(&app, &route, NOW - 1_000, (NOW - 1_000, NOW - 701));
    break_unit(&app, &route, NOW - 600);
    let relays = [RELAY.to_owned()];
    assert_eq!(
        app.retire_gone_recovery_units(&route, Some(&relays), NOW)
            .unwrap(),
        1
    );

    assert_eq!(
        app.retire_gone_recovery_units(&route, Some(&relays), NOW + 100)
            .unwrap(),
        0
    );
    assert_eq!(
        app.recovery_unit_spans(&route, RELAY).unwrap(),
        vec![gone(range(NOW - 700, NOW + 100))]
    );
}

/// New loss reopens nothing a gone relay retired: it raises no probe or
/// notice for a route that no longer carries it.
#[test]
fn loss_reopens_nothing_a_gone_relay_retired() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    owing(&app, &route, NOW - 1_000, (NOW - 1_000, NOW - 501));
    break_unit(&app, &route, NOW);
    app.retire_gone_recovery_units(&route, None, NOW).unwrap();

    app.uncover_recovery_coverage(
        std::slice::from_ref(&route),
        NOW - 800,
        crate::CopyFloorReason::Loss,
    )
    .unwrap();

    let retired = unit(&app, &route, RELAY);
    assert_eq!(
        (retired.state, retired.probe, retired.park),
        (RecoveryUnitState::Retired, false, None)
    );
    assert_eq!(
        app.recovery_unit_spans(&route, RELAY).unwrap(),
        vec![gone(range(NOW - 500, NOW))]
    );
    assert!(app.parked_recovery_routes().unwrap().is_empty());
}

/// An ended route's remainder goes with its units, so it raises no notice.
#[test]
fn an_ended_route_drops_its_remainder() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route = group(1);
    app.widen_recovery_coverage_goals(
        std::slice::from_ref(&route),
        NOW - 1_000,
        crate::CopyFloorReason::Clamp,
    )
    .unwrap();
    app.prune_recovery_coverage(NOW - 800, &[(route.clone(), vec![RELAY.to_owned()])])
        .unwrap();
    assert!(remainder(&app, &route).is_some());

    app.retire_gone_recovery_units(&route, Some(&[RELAY.to_owned()]), NOW)
        .unwrap();
    assert!(remainder(&app, &route).is_some(), "the route goes on");
    app.retire_gone_recovery_units(&route, None, NOW).unwrap();
    assert!(remainder(&app, &route).is_none());
    assert!(app.parked_recovery_routes().unwrap().is_empty());
}

/// A relay that carries its route again owes the whole goal: what it retired
/// as gone is owed again with a fresh budget. A relay still gone stays
/// retired.
#[test]
fn a_returning_relay_owes_its_whole_goal_again() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let (back, still_gone) = (group(1), group(2));
    for route in [&back, &still_gone] {
        owing(&app, route, NOW - 1_000, (NOW - 1_000, NOW - 501));
        break_unit(&app, route, NOW);
        app.retire_gone_recovery_units(route, None, NOW).unwrap();
    }

    assert_eq!(
        app.reopen_returned_recovery_units(|route, relay| route == &back && relay == RELAY)
            .unwrap(),
        1
    );

    let returned = unit(&app, &back, RELAY);
    assert_eq!(
        (returned.state, returned.no_progress, returned.park),
        (RecoveryUnitState::Active, 0, None)
    );
    assert!(app.recovery_unit_spans(&back, RELAY).unwrap().is_empty());
    assert_eq!(
        app.recovery_unit_debt(&back, RELAY, NOW).unwrap(),
        vec![range(NOW - 500, NOW)]
    );
    assert_eq!(
        unit(&app, &still_gone, RELAY).state,
        RecoveryUnitState::Retired
    );
    assert_eq!(
        app.reopen_returned_recovery_units(|_, _| true).unwrap(),
        1,
        "only the still-gone unit is left to reopen"
    );
}

#[test]
fn budget_and_probe_reads_perform_no_writes() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let route = group(9);
    app.widen_recovery_coverage_goals(
        std::slice::from_ref(&route),
        NOW - 600,
        crate::CopyFloorReason::Clamp,
    )
    .unwrap();
    let policy = RecoveryUnitPolicy {
        probe_base_seconds: 7_200,
        ..POLICY
    };
    app.begin_recovery_unit_attempt(&route, RELAY, None, NOW)
        .unwrap();
    let broken = app
        .settle_recovery_unit(&route, RELAY, RecoveryUnitOutcome::Refused, &policy, NOW)
        .unwrap();
    // Advance past the rolling budget window (so the budget row is expired)
    // while remaining before the broken unit's probe time.
    let probe_at = broken.next_attempt_at_seconds;
    let check_at = NOW + 3_600 + 120;
    assert!(check_at < probe_at);

    let before = store.lock().unwrap().total_changes();
    assert_eq!(app.recovery_account_usage(check_at).unwrap().attempts, 0);
    assert_eq!(
        app.recovery_account_paused_until(&policy, check_at)
            .unwrap(),
        None
    );
    assert_eq!(
        app.arm_due_recovery_probes(check_at, policy.max_broken_probes)
            .unwrap(),
        0
    );
    assert_eq!(
        store.lock().unwrap().total_changes(),
        before,
        "expired-budget reads and non-due probe checks must not mutate SQLite"
    );

    // Once the probe time arrives, arm_due_recovery_probes still arms it.
    assert_eq!(
        app.arm_due_recovery_probes(probe_at, policy.max_broken_probes)
            .unwrap(),
        1
    );
}

/// Retention pruning deletes retired units that have no spans, fences, staged
/// rows, coverage, active backoff, or in-window saturation left, and drops
/// unreferenced `account_recovery_relays` rows once their cached caps and
/// cooldowns have aged past the retention floor.
#[test]
fn retention_prune_drops_empty_retired_units_and_stale_unreferenced_relays() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let gone_route = group(1);
    let backoff_route = group(2);
    let live_route = group(3);
    let dropped_relay = "wss://dropped.example";
    let backing_off_relay = "wss://backing-off.example";
    let cooling_relay = "wss://cooling.example";
    let live_no_unit_relay = "wss://live-no-unit.example";

    // 1. A gone unit retired with spans wholly below the upcoming floor, plus
    //    stale cached caps on its exclusive relay.
    app.widen_recovery_coverage_goals(
        std::slice::from_ref(&gone_route),
        NOW - 1_000,
        crate::CopyFloorReason::Clamp,
    )
    .unwrap();
    app.record_recovery_relay_caps(
        dropped_relay,
        Some(RecoveryRelayCaps {
            max_limit: Some(500),
            negentropy: true,
        }),
        NOW - 600,
    )
    .unwrap();
    app.begin_recovery_unit_attempt(&gone_route, dropped_relay, None, NOW - 600)
        .unwrap();
    settle(
        &app,
        &gone_route,
        dropped_relay,
        RecoveryUnitOutcome::NoProgress,
        NOW - 500,
    );
    app.retire_gone_recovery_units(&gone_route, Some(&[dropped_relay.to_owned()]), NOW - 500)
        .unwrap();
    assert_eq!(
        app.recovery_unit(&gone_route, dropped_relay)
            .unwrap()
            .unwrap()
            .state,
        RecoveryUnitState::Retired
    );

    // 2. A dismissed active retired unit currently waiting out a backoff.
    app.widen_recovery_coverage_goals(
        std::slice::from_ref(&backoff_route),
        NOW - 1_000,
        crate::CopyFloorReason::Clamp,
    )
    .unwrap();
    app.begin_recovery_unit_attempt(&backoff_route, backing_off_relay, None, NOW - 600)
        .unwrap();
    settle(
        &app,
        &backoff_route,
        backing_off_relay,
        RecoveryUnitOutcome::NoProgress,
        NOW - 500,
    );
    app.retire_route_park_as_converted(&backoff_route);
    settle(
        &app,
        &backoff_route,
        backing_off_relay,
        RecoveryUnitOutcome::Unreachable,
        NOW,
    );
    assert!(
        app.recovery_unit(&backoff_route, backing_off_relay)
            .unwrap()
            .unwrap()
            .next_attempt_at_seconds
            > 0
    );

    // 3. A live active unit on RELAY with in-window coverage.
    owing(&app, &live_route, NOW - 1_000, (NOW - 1_000, NOW));
    app.begin_recovery_unit_attempt(&live_route, RELAY, None, NOW)
        .unwrap();
    app.record_recovery_relay_caps(
        RELAY,
        Some(RecoveryRelayCaps {
            max_limit: Some(500),
            negentropy: true,
        }),
        NOW,
    )
    .unwrap();

    // 4. An unreferenced relay with a cooldown still above the first floor.
    storage
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO account_recovery_relays
             (relay, unreachable_streak, cooldown_step, cooldown_since_seconds, cooldown_until_seconds)
             VALUES (?1, 3, 1, ?2, ?3)",
            rusqlite::params![cooling_relay, (NOW - 100) as i64, NOW as i64],
        )
        .unwrap();

    // 5. A relay with old cached caps and no recovery rows at all, protected
    //    only by membership in `live_routes`.
    app.record_recovery_relay_caps(
        live_no_unit_relay,
        Some(RecoveryRelayCaps {
            max_limit: Some(500),
            negentropy: true,
        }),
        NOW - 600,
    )
    .unwrap();

    let live_routes = [(
        live_route.clone(),
        vec![RELAY.to_owned(), live_no_unit_relay.to_owned()],
    )];
    app.prune_recovery_coverage(NOW - 200, &live_routes)
        .unwrap();

    assert!(
        app.recovery_unit(&gone_route, dropped_relay)
            .unwrap()
            .is_none(),
        "empty retired unit whose spans aged past floor must be deleted"
    );
    assert!(
        app.recovery_relay_health(dropped_relay).unwrap().is_none(),
        "unreferenced relay with aged caps must be deleted"
    );
    assert!(
        app.recovery_unit(&backoff_route, backing_off_relay)
            .unwrap()
            .is_some(),
        "retired unit with active backoff wait must be preserved"
    );
    assert!(
        app.recovery_relay_health(backing_off_relay)
            .unwrap()
            .is_some(),
        "relay referenced by surviving unit must be preserved"
    );
    assert!(
        app.recovery_unit(&live_route, RELAY).unwrap().is_some(),
        "live active unit must be preserved"
    );
    assert!(
        app.recovery_relay_health(RELAY).unwrap().is_some(),
        "live relay must be preserved"
    );
    assert!(
        app.recovery_relay_health(cooling_relay).unwrap().is_some(),
        "unreferenced relay with cooldown >= floor must be preserved"
    );

    // Once the floor passes the cooling relay's cooldown_until_seconds, it is pruned too.
    app.prune_recovery_coverage(NOW + 1, &live_routes).unwrap();
    assert!(
        app.recovery_relay_health(cooling_relay).unwrap().is_none(),
        "unreferenced relay whose cooldown aged past floor must be deleted"
    );
    assert!(
        app.recovery_relay_health(RELAY).unwrap().is_some(),
        "live relay with active unit must stay even after caps age"
    );
    assert!(
        app.recovery_relay_health(live_no_unit_relay)
            .unwrap()
            .is_some(),
        "unreferenced relay named in current routes must stay even after caps age"
    );
}

/// Bulk `recovery_unit_debts` returns bit-for-bit identical debt ranges and
/// unit states in input order as per-unit reads across Inbox + Group routes,
/// mixed relays, multi-proof partial coverage, cooldown/broken/probing/
/// saturated/retired states, duplicate `(route, relay)` requests, and missing
/// goals, while executing O(1) SQLite statements regardless of unit count.
#[test]
fn bulk_recovery_unit_debts_matches_per_unit_reads_across_states_and_uses_constant_queries() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::cell::Cell;

    thread_local! {
        static DEBT_SQL_COUNT: Cell<usize> = const { Cell::new(0) };
    }
    fn count_sql(_: TraceEvent<'_>) {
        DEBT_SQL_COUNT.with(|count| count.set(count.get() + 1));
    }

    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();

    let inbox = TransportReconciliationRoute::Inbox;
    let active_partial = group(1);
    let saturated = group(2);
    let broken_parked = group(3);
    let broken_probing = group(4);
    let retired_dismissed = group(5);
    let retired_gone = group(6);
    let rejoined = group(7);
    let cooling = group(8);
    let no_goal = group(9);
    let ahead_of_until = group(10);
    let unrelated = group(99);

    // Inbox: multi-proof overlapping coverage.
    app.widen_recovery_coverage_goals(
        std::slice::from_ref(&inbox),
        NOW - 1_000,
        crate::CopyFloorReason::Clamp,
    )
    .unwrap();
    app.record_recovery_coverage(
        &[
            RecoveryCoverageSlice {
                route: &inbox,
                relay: RELAY,
                since_seconds: NOW - 1_000,
                until_seconds: NOW - 700,
                proof: RecoveryCoverageProof::LiveBoundary,
            },
            RecoveryCoverageSlice {
                route: &inbox,
                relay: RELAY,
                since_seconds: NOW - 750,
                until_seconds: NOW - 500,
                proof: RecoveryCoverageProof::Comparison,
            },
        ],
        NOW,
    )
    .unwrap();

    // Active partial coverage with slicing metadata and observed cap.
    owing(&app, &active_partial, NOW - 1_000, (NOW - 900, NOW - 600));
    app.record_recovery_unit_slicing(&active_partial, RELAY, 300, Some(500))
        .unwrap();

    // Saturated unit with planned caps.
    owing(&app, &saturated, NOW - 1_000, (NOW - 1_000, NOW - 801));
    app.begin_recovery_unit_attempt(
        &saturated,
        RELAY,
        Some(RecoveryRelayCaps {
            max_limit: Some(500),
            negentropy: false,
        }),
        NOW,
    )
    .unwrap();
    app.settle_recovery_unit_saturated(
        &saturated,
        RELAY,
        RecoveryUnitOutcome::NoProgress,
        Some(NOW - 800),
        &POLICY,
        NOW,
    )
    .unwrap();

    // Broken parked vs broken probing.
    for route in [&broken_parked, &broken_probing] {
        owing(&app, route, NOW - 1_000, (NOW - 1_000, NOW - 501));
        break_unit(&app, route, NOW);
    }
    app.uncover_recovery_coverage(
        std::slice::from_ref(&broken_probing),
        NOW - 700,
        crate::CopyFloorReason::Loss,
    )
    .unwrap();

    // Retired (Dismissed) with new debt past the retired span.
    owing(
        &app,
        &retired_dismissed,
        NOW - 1_000,
        (NOW - 1_000, NOW - 701),
    );
    break_unit(&app, &retired_dismissed, NOW - 100);
    app.retire_route_park_as_converted(&retired_dismissed);

    // Retired (RouteGone).
    owing(&app, &retired_gone, NOW - 1_000, (NOW - 1_000, NOW - 601));
    app.begin_recovery_unit_attempt(&retired_gone, RELAY, None, NOW - 50)
        .unwrap();
    app.retire_gone_recovery_units(&retired_gone, Some(&[RELAY.to_owned()]), NOW - 50)
        .unwrap();

    // Rejoined (`BeforeThisCopy` retired span below copy floor + debt above).
    owing(&app, &rejoined, NOW - 2_000, (NOW - 2_000, NOW - 1_501));
    app.settle_recovery_rejoin(&crate::RecoveryRejoin {
        group_id: &[7; 16],
        install_epoch: 2,
        routes: &[(rejoined.clone(), vec![RELAY.to_owned()])],
        floor_seconds: NOW - 500,
        now_seconds: NOW - 10,
    })
    .unwrap();

    // Cooling relay + unreachable backoff state.
    owing(&app, &cooling, NOW - 600, (NOW - 600, NOW - 550));
    for _ in 0..POLICY.cooldown_after_unreachable {
        settle(&app, &cooling, OTHER, RecoveryUnitOutcome::Unreachable, NOW);
    }

    // Goal ahead of `until_seconds`.
    owing(&app, &ahead_of_until, NOW - 100, (NOW - 100, NOW - 100));

    // Extra routes in the DB (both queried and unqueried) to verify scaling and filtering.
    owing(&app, &unrelated, NOW - 5_000, (NOW - 5_000, NOW - 4_000));
    let bulk_routes: Vec<TransportReconciliationRoute> = (20u8..45).map(group).collect();
    for route in &bulk_routes {
        owing(&app, route, NOW - 1_200, (NOW - 1_200, NOW - 900));
        cover(&app, route, OTHER, (NOW - 1_200, NOW - 1_100));
        app.begin_recovery_unit_attempt(route, RELAY, None, NOW - 5)
            .unwrap();
    }

    let mut queries: Vec<(&TransportReconciliationRoute, &str, u64)> = vec![
        (&inbox, RELAY, NOW),
        (&inbox, OTHER, NOW),
        (&active_partial, RELAY, NOW),
        (&active_partial, RELAY, NOW - 700), // duplicate (route, relay) with earlier until
        (&saturated, RELAY, NOW),
        (&broken_parked, RELAY, NOW),
        (&broken_probing, RELAY, NOW),
        (&retired_dismissed, RELAY, NOW),
        (&retired_gone, RELAY, NOW),
        (&rejoined, RELAY, NOW),
        (&cooling, OTHER, NOW),
        (&no_goal, RELAY, NOW),
        (&ahead_of_until, RELAY, NOW - 200),
        (&ahead_of_until, RELAY, NOW - 100), // exact goal == until boundary
    ];
    for route in &bulk_routes {
        queries.push((route, RELAY, NOW));
        queries.push((route, OTHER, NOW));
    }

    DEBT_SQL_COUNT.with(|count| count.set(0));
    storage
        .lock()
        .unwrap()
        .trace_v2(TraceEventCodes::SQLITE_TRACE_STMT, Some(count_sql))
        .unwrap();
    let bulk = app.recovery_unit_debts(&queries).unwrap();
    storage
        .lock()
        .unwrap()
        .trace_v2(
            TraceEventCodes::empty(),
            None::<fn(rusqlite::trace::TraceEvent<'_>)>,
        )
        .unwrap();
    let stmt_count = DEBT_SQL_COUNT.with(Cell::get);

    assert!(
        stmt_count <= 4,
        "expected O(1) <= 4 SQL statements for {} units, got {stmt_count}",
        queries.len()
    );
    assert_eq!(bulk.len(), queries.len());
    for (index, ((route, relay, until), (debt, unit))) in queries.iter().zip(bulk).enumerate() {
        let expected_debt = app.recovery_unit_debt(route, relay, *until).unwrap();
        let expected_unit = app.recovery_unit(route, relay).unwrap();
        assert_eq!(
            debt, expected_debt,
            "debt mismatch at query index {index} for relay {relay}"
        );
        assert!(
            unit == expected_unit,
            "unit state mismatch at query index {index} for relay {relay}"
        );
    }

    // Empty request executes zero SQL statements.
    DEBT_SQL_COUNT.with(|count| count.set(0));
    storage
        .lock()
        .unwrap()
        .trace_v2(TraceEventCodes::SQLITE_TRACE_STMT, Some(count_sql))
        .unwrap();
    assert!(app.recovery_unit_debts(&[]).unwrap().is_empty());
    storage
        .lock()
        .unwrap()
        .trace_v2(
            TraceEventCodes::empty(),
            None::<fn(rusqlite::trace::TraceEvent<'_>)>,
        )
        .unwrap();
    assert_eq!(DEBT_SQL_COUNT.with(Cell::get), 0);
}

/// Bulk `recovery_recheck_owed_seconds` matches exact per-unit semantics across
/// Inbox + Group routes, multi-proof overlapping coverage, `Dismissed` /
/// `RouteGone` / `BeforeThisCopy` retired spans, excluded `PARKED_SPAN`,
/// rejoin copy-floor clamping, duplicate `(route, relay)` with distinct
/// windows, inverted windows, and out-of-range bounds, in O(1) SQL statements.
#[test]
fn bulk_recovery_recheck_owed_seconds_matches_edge_cases_and_uses_constant_queries() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::cell::Cell;

    thread_local! {
        static RECHECK_SQL_COUNT: Cell<usize> = const { Cell::new(0) };
    }
    fn count_sql(_: TraceEvent<'_>) {
        RECHECK_SQL_COUNT.with(|count| count.set(count.get() + 1));
    }

    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();

    let inbox = TransportReconciliationRoute::Inbox;
    let mixed = group(1);
    let parked_only = group(2);
    let rejoined = group(3);
    let route_gone = group(4);
    let untouched = group(5);

    // Inbox: overlapping multi-proof coverage on [NOW - 500, NOW - 300] and [NOW - 400, NOW - 200].
    app.record_recovery_coverage(
        &[
            RecoveryCoverageSlice {
                route: &inbox,
                relay: RELAY,
                since_seconds: NOW - 500,
                until_seconds: NOW - 300,
                proof: RecoveryCoverageProof::LiveBoundary,
            },
            RecoveryCoverageSlice {
                route: &inbox,
                relay: RELAY,
                since_seconds: NOW - 400,
                until_seconds: NOW - 200,
                proof: RecoveryCoverageProof::Comparison,
            },
        ],
        NOW,
    )
    .unwrap();

    // `mixed`: retire Dismissed [NOW - 700, NOW] and cover [NOW - 1_000, NOW - 600].
    owing(&app, &mixed, NOW - 1_000, (NOW - 1_000, NOW - 701));
    break_unit(&app, &mixed, NOW);
    app.retire_route_park_as_converted(&mixed);
    cover(&app, &mixed, RELAY, (NOW - 1_000, NOW - 600));

    // `parked_only`: cover only NOW - 300 and park [NOW - 299, NOW].
    owing(&app, &parked_only, NOW - 300, (NOW - 300, NOW - 300));
    break_unit(&app, &parked_only, NOW);

    // `rejoined`: coverage [NOW - 1_000, NOW - 800] and [NOW - 400, NOW - 200],
    // rejoin copy floor at NOW - 500 (so BeforeThisCopy retired spans and pre-floor
    // coverage below NOW - 500 must be excluded by clamping to copy floor).
    owing(&app, &rejoined, NOW - 1_000, (NOW - 1_000, NOW - 800));
    cover(&app, &rejoined, RELAY, (NOW - 400, NOW - 200));
    app.settle_recovery_rejoin(&crate::RecoveryRejoin {
        group_id: &[3; 16],
        install_epoch: 4,
        routes: &[(rejoined.clone(), vec![RELAY.to_owned()])],
        floor_seconds: NOW - 500,
        now_seconds: NOW,
    })
    .unwrap();

    // `route_gone`: RouteGone retired span counts for re-check.
    owing(&app, &route_gone, NOW - 600, (NOW - 600, NOW - 501));
    app.begin_recovery_unit_attempt(&route_gone, RELAY, None, NOW - 10)
        .unwrap();
    app.retire_gone_recovery_units(&route_gone, Some(&[RELAY.to_owned()]), NOW - 10)
        .unwrap();

    // Extra bulk routes to test O(1) statement count scaling.
    let bulk_routes: Vec<TransportReconciliationRoute> = (20u8..45).map(group).collect();
    for route in &bulk_routes {
        cover(&app, route, RELAY, (NOW - 1_000, NOW - 901)); // 100s
        cover(&app, route, OTHER, (NOW - 500, NOW - 451)); // 50s
    }

    let mut queries: Vec<(&TransportReconciliationRoute, &str, u64, u64)> = vec![
        (&inbox, RELAY, NOW - 600, NOW - 100), // union [NOW-500, NOW-200] -> 301
        (&inbox, RELAY, NOW - 450, NOW - 350), // duplicate (route, relay), clipped -> 101
        (&mixed, RELAY, NOW - 900, NOW - 450), // 451
        (&mixed, RELAY, NOW - 450, NOW - 900), // inverted -> 0
        (&parked_only, RELAY, NOW - 299, NOW), // parked excluded -> 0
        (&parked_only, RELAY, NOW - 300, NOW), // only NOW-300 covered -> 1
        (&rejoined, RELAY, NOW - 1_000, NOW),  // clamped to NOW-500, [NOW-400, NOW-200] -> 201
        (&rejoined, RELAY, NOW - 1_000, NOW - 501), // wholly below copy floor -> 0
        (&route_gone, RELAY, NOW - 600, NOW - 10), // covered [600..501] + RouteGone [500..10] -> 591
        (&untouched, RELAY, NOW - 1_000, NOW),     // 0
    ];
    let mut expected = vec![301, 101, 451, 0, 0, 1, 201, 0, 591, 0];
    for route in &bulk_routes {
        queries.push((route, RELAY, NOW - 1_200, NOW));
        expected.push(100);
        queries.push((route, OTHER, NOW - 1_200, NOW));
        expected.push(50);
    }

    RECHECK_SQL_COUNT.with(|count| count.set(0));
    storage
        .lock()
        .unwrap()
        .trace_v2(TraceEventCodes::SQLITE_TRACE_STMT, Some(count_sql))
        .unwrap();
    let actual = app.recovery_recheck_owed_seconds(&queries).unwrap();
    storage
        .lock()
        .unwrap()
        .trace_v2(
            TraceEventCodes::empty(),
            None::<fn(rusqlite::trace::TraceEvent<'_>)>,
        )
        .unwrap();
    let stmt_count = RECHECK_SQL_COUNT.with(Cell::get);

    assert_eq!(actual, expected);
    assert!(
        stmt_count <= 3,
        "expected O(1) <= 3 SQL statements for {} recheck queries, got {stmt_count}",
        queries.len()
    );

    // Non-empty window exceeding SQLite i64 range still returns Serialization error.
    let err = app.recovery_recheck_owed_seconds(&[(&inbox, RELAY, 0, u64::MAX)]);
    assert!(matches!(
        err,
        Err(StorageError::Serialization(ref message)) if message == "invalid recovery coverage"
    ));
}

/// `seed_recovery_recheck_baselines` seeds missing `(route, relay)` rows with
/// `recheck_completed_at_seconds = Some(now)` in one transaction and NEVER
/// overwrites an existing row (whether explicitly armed `NULL` or already
/// stamped). Empty input is a no-op; invalid input writes nothing.
#[test]
fn seed_recovery_recheck_baselines_seeds_missing_without_overwriting_existing_rows() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let fresh_a = group(1);
    let fresh_b = group(2);
    let armed_due = group(3);
    let already_done = group(4);

    // Empty input touches nothing.
    let changes_before = storage.lock().unwrap().total_changes();
    assert_eq!(app.seed_recovery_recheck_baselines(&[], NOW).unwrap(), 0);
    assert_eq!(storage.lock().unwrap().total_changes(), changes_before);

    // Pre-create an explicitly due (`NULL`) row and an already-completed row.
    app.make_recovery_recheck_due(&armed_due, Some(RELAY), None)
        .unwrap();
    assert_eq!(
        unit(&app, &armed_due, RELAY).recheck.completed_at_seconds,
        None
    );
    app.record_recovery_recheck(&already_done, RELAY, 0, 0, true, NOW - 500)
        .unwrap();
    assert_eq!(
        unit(&app, &already_done, RELAY)
            .recheck
            .completed_at_seconds,
        Some(NOW - 500)
    );

    // Invalid batch with an empty relay fails before writing any row.
    let invalid = app.seed_recovery_recheck_baselines(&[(&fresh_a, RELAY), (&fresh_b, "")], NOW);
    assert!(matches!(
        invalid,
        Err(StorageError::Serialization(ref message)) if message == "invalid recovery coverage"
    ));
    assert!(app.recovery_unit(&fresh_a, RELAY).unwrap().is_none());

    // Valid batch inserts only the two missing rows and preserves existing ones.
    let inserted = app
        .seed_recovery_recheck_baselines(
            &[
                (&fresh_a, RELAY),
                (&fresh_b, OTHER),
                (&armed_due, RELAY),
                (&already_done, RELAY),
            ],
            NOW,
        )
        .unwrap();
    assert_eq!(inserted, 2);
    assert_eq!(
        unit(&app, &fresh_a, RELAY).recheck,
        RecoveryRecheckPass {
            position_seconds: None,
            completed_at_seconds: Some(NOW),
            revision: 0,
        }
    );
    assert_eq!(
        unit(&app, &fresh_b, OTHER).recheck,
        RecoveryRecheckPass {
            position_seconds: None,
            completed_at_seconds: Some(NOW),
            revision: 0,
        }
    );
    assert_eq!(
        unit(&app, &armed_due, RELAY).recheck.completed_at_seconds,
        None,
        "INSERT OR IGNORE must never overwrite an explicit NULL recheck"
    );
    assert_eq!(
        unit(&app, &already_done, RELAY)
            .recheck
            .completed_at_seconds,
        Some(NOW - 500),
        "INSERT OR IGNORE must never overwrite an existing completion timestamp"
    );
}

/// `ensure_recovery_units_for_repair` + `rearm_all_recovery_units` ensures even
/// brand-new unseeded `(route, relay)` pairs get explicitly due rows (`NULL`)
/// whose revision increments, and subsequent normal debt attempts (`INSERT OR
/// IGNORE` with `Some(now)`) never overwrite that explicit `NULL`.
#[test]
fn ensure_recovery_units_for_repair_creates_due_units_preserved_across_debt_attempts() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let unseeded = group(1);
    let seeded = group(2);

    // Empty input is a lock-free no-op.
    app.ensure_recovery_units_for_repair(&[]).unwrap();
    // Invalid empty relay rejects before mutating anything.
    let err = app.ensure_recovery_units_for_repair(&[(&unseeded, RELAY), (&seeded, "")]);
    assert!(matches!(
        err,
        Err(StorageError::Serialization(ref message)) if message == "invalid recovery coverage"
    ));
    assert!(app.recovery_unit(&unseeded, RELAY).unwrap().is_none());

    // Pre-seed `seeded` as completed at `NOW - 100`.
    assert_eq!(
        app.seed_recovery_recheck_baselines(&[(&seeded, RELAY)], NOW - 100)
            .unwrap(),
        1
    );

    // Explicit repair ensures missing pairs, then rearms all rows in one tx.
    app.with_transaction(|| {
        app.ensure_recovery_units_for_repair(&[(&unseeded, RELAY), (&seeded, RELAY)])?;
        app.rearm_all_recovery_units()?;
        Ok::<_, StorageError>(())
    })
    .unwrap();

    for route in [&unseeded, &seeded] {
        assert_eq!(
            unit(&app, route, RELAY).recheck,
            RecoveryRecheckPass {
                position_seconds: None,
                completed_at_seconds: None,
                revision: 1,
            }
        );
    }

    // Subsequent debt attempt & settle must NOT overwrite explicit NULL.
    app.begin_recovery_unit_attempt(&unseeded, RELAY, None, NOW + 10)
        .unwrap();
    app.settle_recovery_unit_saturated(
        &unseeded,
        RELAY,
        RecoveryUnitOutcome::Advanced,
        None,
        &POLICY,
        NOW + 11,
    )
    .unwrap();
    assert_eq!(
        unit(&app, &unseeded, RELAY).recheck,
        RecoveryRecheckPass {
            position_seconds: None,
            completed_at_seconds: None,
            revision: 1,
        },
        "debt begin/settle must never overwrite repair-armed NULL recheck"
    );
}

/// Durable per-route slow pacing and rolling-hour route quotas pause only the
/// offending group route across storage reopen without tripping the account
/// breaker, leave `Inbox` exempt, clear on route retirement and explicit
/// repair, and bulk-load in constant SQLite statements.
#[test]
fn route_pacing_and_budget_survive_reopen_and_enforce_hourly_cap() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::cell::Cell;

    thread_local! {
        static ROUTE_SCHEDULE_SQL_COUNT: Cell<usize> = const { Cell::new(0) };
    }
    fn count_sql(event: TraceEvent<'_>) {
        if let TraceEvent::Stmt(_, _) = event {
            ROUTE_SCHEDULE_SQL_COUNT.with(|count| count.set(count.get() + 1));
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let key = SqlCipherKey::raw([0x7a; 32]);
    let path = dir.path().join("route_pacing.sqlite");
    let slow_group = group(1);
    let byte_noisy_group = group(2);
    let healthy_group = group(3);
    let inbox = TransportReconciliationRoute::Inbox;
    let policy = RecoveryUnitPolicy {
        max_attempts_per_hour: 100,
        max_event_bytes_per_hour: 100_000,
        slow_route_demote_streak: 2,
        slow_route_backoff_streak: 4,
        slow_route_backoff_base_seconds: 30,
        slow_route_backoff_cap_seconds: 120,
        max_route_attempts_per_hour: 3,
        max_route_event_bytes_per_hour: 1_000,
        ..POLICY
    };
    let rolls_off = (NOW / 60 + 1) * 60 + 3_600;

    let (slow_before, byte_before) = {
        let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let app = storage.app_storage();

        // 1. Two slow quanta demote `slow_group` without starting backoff yet.
        for i in 0..2 {
            app.begin_recovery_unit_attempt(&slow_group, RELAY, None, NOW + i)
                .unwrap();
            app.settle_recovery_unit_with_pacing(
                &slow_group,
                RELAY,
                RecoveryUnitOutcome::Advanced,
                None,
                RecoveryRoutePacingUpdate::Slow,
                &policy,
                NOW + i,
            )
            .unwrap();
        }
        let after_two = app
            .recovery_route_schedule(&slow_group, &policy, NOW + 2)
            .unwrap();
        assert_eq!(after_two.pacing.slow_streak, 2);
        assert!(after_two.is_demoted(&policy));
        assert_eq!(after_two.pacing.backoff_step, 0);
        assert_eq!(after_two.pacing.next_attempt_at_seconds, 0);
        assert_eq!(after_two.paused_until_seconds, None);

        // 2. Third slow quantum hits the per-route hourly attempts cap (3) while
        //    leaving the account breaker and healthy sibling unaffected.
        app.begin_recovery_unit_attempt(&slow_group, RELAY, None, NOW + 2)
            .unwrap();
        app.settle_recovery_unit_with_pacing(
            &slow_group,
            RELAY,
            RecoveryUnitOutcome::Advanced,
            None,
            RecoveryRoutePacingUpdate::Slow,
            &policy,
            NOW + 2,
        )
        .unwrap();
        let after_three = app
            .recovery_route_schedule(&slow_group, &policy, NOW + 3)
            .unwrap();
        assert_eq!(after_three.pacing.slow_streak, 3);
        assert_eq!(after_three.paused_until_seconds, Some(rolls_off));
        assert_eq!(
            app.recovery_account_paused_until(&policy, NOW + 3).unwrap(),
            None,
            "per-route attempt cap must never trip the account breaker"
        );
        assert_eq!(
            app.recovery_route_schedule(&healthy_group, &policy, NOW + 3)
                .unwrap(),
            RecoveryRouteSchedule::default()
        );

        // 3. Quanta 4..=7 enter exponential slow-route backoff (30, 60, 120, 120).
        let mut delays = Vec::new();
        for i in 0..4u64 {
            let at = NOW + 10 + i;
            app.begin_recovery_unit_attempt(&slow_group, RELAY, None, at)
                .unwrap();
            app.settle_recovery_unit_with_pacing(
                &slow_group,
                RELAY,
                RecoveryUnitOutcome::Advanced,
                None,
                RecoveryRoutePacingUpdate::Slow,
                &policy,
                at,
            )
            .unwrap();
            let sched = app
                .recovery_route_schedule(&slow_group, &policy, at)
                .unwrap();
            delays.push(sched.pacing.next_attempt_at_seconds - at);
        }
        assert_eq!(delays, vec![30, 60, 120, 120]);

        // 4. `Unchanged` (e.g. Unreachable) preserves slow_streak and backoff.
        let before_unreachable = app
            .recovery_route_schedule(&slow_group, &policy, NOW + 20)
            .unwrap();
        app.begin_recovery_unit_attempt(&slow_group, RELAY, None, NOW + 20)
            .unwrap();
        app.settle_recovery_unit_with_pacing(
            &slow_group,
            RELAY,
            RecoveryUnitOutcome::Unreachable,
            None,
            RecoveryRoutePacingUpdate::Unchanged,
            &policy,
            NOW + 20,
        )
        .unwrap();
        assert_eq!(
            app.recovery_route_schedule(&slow_group, &policy, NOW + 20)
                .unwrap()
                .pacing,
            before_unreachable.pacing
        );

        // 5. `byte_noisy_group` hits per-route hourly byte cap without tripping
        //    the account breaker or healthy sibling.
        app.connection
            .with_transaction(|| {
                charge_event_bytes_tx(&*app.lock()?, &byte_noisy_group, 1_000, NOW)
            })
            .unwrap();
        let byte_sched = app
            .recovery_route_schedule(&byte_noisy_group, &policy, NOW + 20)
            .unwrap();
        assert_eq!(byte_sched.paused_until_seconds, Some(rolls_off));
        assert_eq!(
            app.recovery_account_paused_until(&policy, NOW + 20)
                .unwrap(),
            None
        );

        // 6. `Inbox` is completely exempt from per-route budget and slow pacing.
        for i in 0..5u64 {
            app.begin_recovery_unit_attempt(&inbox, RELAY, None, NOW + i)
                .unwrap();
            app.settle_recovery_unit_with_pacing(
                &inbox,
                RELAY,
                RecoveryUnitOutcome::Advanced,
                None,
                RecoveryRoutePacingUpdate::Slow,
                &policy,
                NOW + i,
            )
            .unwrap();
        }
        app.connection
            .with_transaction(|| charge_event_bytes_tx(&*app.lock()?, &inbox, 5_000, NOW))
            .unwrap();
        assert_eq!(
            app.recovery_route_usage(&inbox, NOW + 20).unwrap(),
            RecoveryAccountUsage::default()
        );
        assert_eq!(
            app.recovery_route_schedule(&inbox, &policy, NOW + 20)
                .unwrap(),
            RecoveryRouteSchedule::default()
        );

        (
            app.recovery_route_schedule(&slow_group, &policy, NOW + 20)
                .unwrap(),
            byte_sched,
        )
    };

    // 7. Reopen encrypted storage: route pacing and hourly caps survive intact.
    let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let app = storage.app_storage();
    assert_eq!(
        app.recovery_route_schedule(&slow_group, &policy, NOW + 20)
            .unwrap(),
        slow_before
    );
    assert_eq!(
        app.recovery_route_schedule(&byte_noisy_group, &policy, NOW + 20)
            .unwrap(),
        byte_before
    );
    assert_eq!(
        app.recovery_account_paused_until(&policy, NOW + 20)
            .unwrap(),
        None
    );

    // 8. Bulk `recovery_route_schedules` matches point reads and executes
    //    constant (2) SQLite statements regardless of route count.
    for seed in 10u8..50 {
        let r = group(seed);
        app.begin_recovery_unit_attempt(&r, RELAY, None, NOW)
            .unwrap();
        app.settle_recovery_unit_with_pacing(
            &r,
            RELAY,
            RecoveryUnitOutcome::Advanced,
            None,
            RecoveryRoutePacingUpdate::Slow,
            &policy,
            NOW,
        )
        .unwrap();
    }
    ROUTE_SCHEDULE_SQL_COUNT.with(|c| c.set(0));
    storage
        .lock()
        .unwrap()
        .trace_v2(TraceEventCodes::SQLITE_TRACE_STMT, Some(count_sql))
        .unwrap();
    let bulk = app.recovery_route_schedules(&policy, NOW + 20).unwrap();
    storage
        .lock()
        .unwrap()
        .trace_v2(
            TraceEventCodes::empty(),
            None::<fn(rusqlite::trace::TraceEvent<'_>)>,
        )
        .unwrap();
    assert_eq!(
        ROUTE_SCHEDULE_SQL_COUNT.with(Cell::get),
        2,
        "recovery_route_schedules must stay O(1) at 2 SQL statements"
    );
    assert!(!bulk.contains_key(&inbox));
    assert_eq!(bulk.get(&slow_group), Some(&slow_before));
    assert_eq!(bulk.get(&byte_noisy_group), Some(&byte_before));
    assert_eq!(bulk.get(&healthy_group), None);

    // 9. `DemoteOnly` keeps the route demoted while clearing sleep backoff;
    //    `Reset` clears slow pacing; route retirement clears that route's
    //    budget/pacing; `clear_recovery_route_pacing_and_budget` clears all
    //    route pacing/budget while preserving `account_recovery_budget`; and
    //    explicit repair clears all remaining routes.
    app.begin_recovery_unit_attempt(&slow_group, RELAY, None, NOW + 29)
        .unwrap();
    app.settle_recovery_unit_with_pacing(
        &slow_group,
        RELAY,
        RecoveryUnitOutcome::Advanced,
        None,
        RecoveryRoutePacingUpdate::DemoteOnly,
        &policy,
        NOW + 29,
    )
    .unwrap();
    let after_demote_only = app
        .recovery_route_schedule(&slow_group, &policy, NOW + 29)
        .unwrap();
    assert!(
        after_demote_only.is_demoted(&policy),
        "DemoteOnly must keep slow_streak >= demote threshold"
    );
    assert_eq!(after_demote_only.pacing.backoff_step, 0);
    assert_eq!(after_demote_only.pacing.next_attempt_at_seconds, 0);

    app.begin_recovery_unit_attempt(&slow_group, RELAY, None, NOW + 30)
        .unwrap();
    app.settle_recovery_unit_with_pacing(
        &slow_group,
        RELAY,
        RecoveryUnitOutcome::Advanced,
        None,
        RecoveryRoutePacingUpdate::Reset,
        &policy,
        NOW + 30,
    )
    .unwrap();
    assert_eq!(
        app.recovery_route_schedule(&slow_group, &policy, NOW + 30)
            .unwrap()
            .pacing,
        RecoveryRoutePacing::default()
    );

    app.retire_gone_recovery_units(&byte_noisy_group, None, NOW + 31)
        .unwrap();
    assert_eq!(
        app.recovery_route_usage(&byte_noisy_group, NOW + 31)
            .unwrap(),
        RecoveryAccountUsage::default()
    );
    assert_eq!(
        app.recovery_route_schedule(&byte_noisy_group, &policy, NOW + 31)
            .unwrap(),
        RecoveryRouteSchedule::default()
    );
    assert!(
        app.recovery_route_usage(&slow_group, NOW + 31)
            .unwrap()
            .attempts
            > 0,
        "retiring one route must leave other routes' budgets intact"
    );

    let account_usage_before_clear = app.recovery_account_usage(NOW + 32).unwrap();
    assert!(account_usage_before_clear.attempts > 0);
    app.clear_recovery_route_pacing_and_budget().unwrap();
    assert!(
        app.recovery_route_schedules(&policy, NOW + 32)
            .unwrap()
            .is_empty(),
        "clear_recovery_route_pacing_and_budget must clear route pacing and budgets"
    );
    assert_eq!(
        app.recovery_account_usage(NOW + 32).unwrap(),
        account_usage_before_clear,
        "clear_recovery_route_pacing_and_budget must preserve account_recovery_budget"
    );

    app.begin_recovery_unit_attempt(&slow_group, RELAY, None, NOW + 33)
        .unwrap();
    app.rearm_all_recovery_units().unwrap();
    assert!(
        app.recovery_route_schedules(&policy, NOW + 33)
            .unwrap()
            .is_empty(),
        "explicit repair rearm must clear all route pacing and route budgets"
    );

    // 10. `charge_recovery_batch_bytes`: zero no-op, single account total with
    //     per-route shares (`Inbox` exempt), and account-only charging when
    //     `route_bytes` is empty (e.g., `RelayFailed` mid-wire reads).
    let usage_before_batch = app.recovery_account_usage(NOW + 40).unwrap();
    app.charge_recovery_batch_bytes(0, &[(&slow_group, 0), (&inbox, 9_999)], NOW + 40)
        .unwrap();
    assert_eq!(
        app.recovery_account_usage(NOW + 40).unwrap(),
        usage_before_batch
    );
    assert_eq!(
        app.recovery_route_usage(&slow_group, NOW + 40).unwrap(),
        RecoveryAccountUsage::default()
    );
    app.charge_recovery_batch_bytes(
        5_000,
        &[
            (&slow_group, 1_500),
            (&byte_noisy_group, 3_500),
            (&inbox, 999),
        ],
        NOW + 40,
    )
    .unwrap();
    assert_eq!(
        app.recovery_account_usage(NOW + 40).unwrap().event_bytes,
        usage_before_batch.event_bytes + 5_000
    );
    assert_eq!(
        app.recovery_route_usage(&slow_group, NOW + 40)
            .unwrap()
            .event_bytes,
        1_500
    );
    assert_eq!(
        app.recovery_route_usage(&byte_noisy_group, NOW + 40)
            .unwrap()
            .event_bytes,
        3_500
    );
    assert_eq!(
        app.recovery_route_usage(&inbox, NOW + 40)
            .unwrap()
            .event_bytes,
        0
    );
    app.charge_recovery_batch_bytes(700, &[], NOW + 40).unwrap();
    assert_eq!(
        app.recovery_account_usage(NOW + 40).unwrap().event_bytes,
        usage_before_batch.event_bytes + 5_700
    );
    assert_eq!(
        app.recovery_route_usage(&slow_group, NOW + 40)
            .unwrap()
            .event_bytes,
        1_500
    );
}

/// A broken unit stops arming timed probes once `max_broken_probes` failed
/// probes have run — across `Refused`, `NoProgress`, `Unreachable`, and
/// `RateLimited` probe failures — eliminating infinite 24h wakeups, while
/// fresh loss and explicit repair still revive it.
#[test]
fn broken_unit_stops_arming_probes_after_max_broken_probes() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let route_loss = group(1);
    let route_repair = group(2);
    let route_unreachable = group(3);
    let route_rate_limited = group(4);
    for route in [
        &route_loss,
        &route_repair,
        &route_unreachable,
        &route_rate_limited,
    ] {
        owing(&app, route, NOW - 1_000, (NOW - 1_000, NOW - 501));
    }

    let exhaust_probes = |route: &TransportReconciliationRoute,
                          outcome_for: fn(u32) -> RecoveryUnitOutcome| {
        let mut current = settle(&app, route, RELAY, RecoveryUnitOutcome::Refused, NOW);
        assert!(matches!(current.state, RecoveryUnitState::Broken(_)));
        assert_eq!(current.backoff_step, 1);

        for probe_num in 1..=POLICY.max_broken_probes {
            let pending = app
                .pending_recovery_probes(POLICY.max_broken_probes)
                .unwrap();
            assert!(
                pending.iter().any(|u| u.route == *route),
                "probe {probe_num} must remain pending"
            );
            let due = current.next_attempt_at_seconds;
            assert_eq!(
                app.arm_due_recovery_probes(due, POLICY.max_broken_probes)
                    .unwrap(),
                1,
                "probe {probe_num} must arm when due"
            );
            current = settle(&app, route, RELAY, outcome_for(probe_num), due);
            assert_eq!(current.backoff_step, probe_num + 1);
            assert!(!current.probe);
        }

        // After `max_broken_probes` failed probes, no more timed probes arm.
        assert!(
            app.pending_recovery_probes(POLICY.max_broken_probes)
                .unwrap()
                .iter()
                .all(|u| u.route != *route),
            "capped broken unit must disappear from pending_recovery_probes"
        );
        assert_eq!(
            app.arm_due_recovery_probes(u64::MAX / 2, POLICY.max_broken_probes)
                .unwrap(),
            0,
            "capped broken unit must never arm another timed probe"
        );
        assert!(matches!(
            unit(&app, route, RELAY).state,
            RecoveryUnitState::Broken(_)
        ));
        assert!(!unit(&app, route, RELAY).probe);
    };

    fn refused_or_no_progress(probe_num: u32) -> RecoveryUnitOutcome {
        if probe_num.is_multiple_of(2) {
            RecoveryUnitOutcome::NoProgress
        } else {
            RecoveryUnitOutcome::Refused
        }
    }
    fn always_unreachable(_: u32) -> RecoveryUnitOutcome {
        RecoveryUnitOutcome::Unreachable
    }
    fn always_rate_limited(_: u32) -> RecoveryUnitOutcome {
        RecoveryUnitOutcome::RateLimited
    }

    exhaust_probes(&route_loss, refused_or_no_progress);
    exhaust_probes(&route_repair, refused_or_no_progress);
    exhaust_probes(&route_unreachable, always_unreachable);
    exhaust_probes(&route_rate_limited, always_rate_limited);

    // 1. Fresh loss revives a capped broken unit with a probe allowance.
    app.uncover_recovery_coverage(
        std::slice::from_ref(&route_loss),
        NOW - 200,
        crate::CopyFloorReason::Loss,
    )
    .unwrap();
    assert!(
        unit(&app, &route_loss, RELAY).probe,
        "fresh loss must revive a probe-capped broken unit"
    );
    let recovered = settle(
        &app,
        &route_loss,
        RELAY,
        RecoveryUnitOutcome::Advanced,
        NOW + 10,
    );
    assert_eq!(recovered.state, RecoveryUnitState::Active);
    assert_eq!(recovered.backoff_step, 0);

    // 2. Explicit repair (`rearm_all_recovery_units`) revives the other unit.
    app.rearm_all_recovery_units().unwrap();
    let repaired = unit(&app, &route_repair, RELAY);
    assert_eq!(repaired.state, RecoveryUnitState::Active);
    assert_eq!(repaired.backoff_step, 0);
    assert_eq!(repaired.park, None);
}

/// Retention pruning re-arms any `Broken` unit whose parked spans all aged past
/// the floor, so it stops firing phantom probes on empty debt, while preserving
/// `Broken` units that still have in-window parked spans.
#[test]
fn prune_spans_clears_broken_state_once_all_parked_spans_expire() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let app = storage.app_storage();
    let expired = group(1);
    let surviving = group(2);

    // `expired` has parked debt only in [NOW - 500, NOW - 301].
    owing(&app, &expired, NOW - 500, (NOW - 300, NOW));
    let expired_broken = settle(&app, &expired, RELAY, RecoveryUnitOutcome::Refused, NOW);
    assert!(matches!(expired_broken.state, RecoveryUnitState::Broken(_)));

    // `surviving` has parked debt across [NOW - 500, NOW].
    app.widen_recovery_coverage_goals(
        std::slice::from_ref(&surviving),
        NOW - 500,
        crate::CopyFloorReason::Clamp,
    )
    .unwrap();
    let surviving_broken = settle(&app, &surviving, RELAY, RecoveryUnitOutcome::Refused, NOW);
    assert!(matches!(
        surviving_broken.state,
        RecoveryUnitState::Broken(_)
    ));

    // Prune at floor = NOW - 200: `expired`'s parked spans all drop; `surviving`'s
    // parked span trims to [NOW - 200, NOW].
    app.prune_recovery_coverage(
        NOW - 200,
        &[
            (expired.clone(), vec![RELAY.to_owned()]),
            (surviving.clone(), vec![RELAY.to_owned()]),
        ],
    )
    .unwrap();

    let expired_after = unit(&app, &expired, RELAY);
    assert_eq!(expired_after.state, RecoveryUnitState::Active);
    assert_eq!(expired_after.park, None);
    assert!(!expired_after.probe);
    assert_eq!(expired_after.no_progress, 0);
    assert_eq!(expired_after.backoff_step, 0);
    assert_eq!(expired_after.next_attempt_at_seconds, 0);
    assert!(app.recovery_unit_spans(&expired, RELAY).unwrap().is_empty());

    let surviving_after = unit(&app, &surviving, RELAY);
    assert!(matches!(
        surviving_after.state,
        RecoveryUnitState::Broken(_)
    ));
    assert!(surviving_after.park.is_some());
    assert_eq!(
        app.recovery_unit_spans(&surviving, RELAY).unwrap(),
        vec![RecoveryUnitSpan {
            range: range(NOW - 200, NOW),
            retired: None,
        }]
    );

    // Only `surviving` remains in `pending_recovery_probes`.
    let pending = app
        .pending_recovery_probes(POLICY.max_broken_probes)
        .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].route, surviving);
}
