//! The live boundary and its provisional tail (mdk#2660 phase 4): what a
//! live REQ's count proves, what its open REQ vouches for while it lasts, and
//! what ends that.
use std::collections::BTreeMap;
use std::time::Duration;

use storage_sqlite::{RecoveryCoverageProof, TransportReconciliationRoute};
use transport_nostr_adapter::{
    RELAY_REPLAY_PAGE_LIMIT, ReplayFenceTicket, ReplayLiveCount, ReplaySourceGeneration,
};

use super::scenario_tests::{
    Fixture, RELAY, STORED_AT, await_admission, fault_connection, fixture, fixture_with_stored,
    owed, reactivate, receipt, relay, release_receipt, routes, scripted_app, set_recent_cursor,
};
use super::{
    CachedReleasedBounds, LiveCountFact, LiveCoverage, fence_plan, live_boundary_since,
    observe_live_counts, retention_floor,
};
use crate::client::AppClient;
use crate::client::history_recovery::recovery_runner::LiveFence;
use crate::client::history_recovery::recovery_runner::LiveTailRead;
use crate::tests::client_on_app_relay_plane;
use crate::unix_now_seconds;

const HOUR: u64 = 60 * 60;

/// When the counts below were requested.
const REQUESTED: u64 = 1_000;

const INBOX: TransportReconciliationRoute = TransportReconciliationRoute::Inbox;

fn count(events: usize, oldest: Option<u64>) -> ReplayLiveCount {
    ReplayLiveCount {
        events,
        oldest,
        requested_at: REQUESTED,
        live_from: REQUESTED,
        sent_nothing: false,
        withheld: false,
    }
}

/// An empty count whose relay sent no EVENT frame at all, as the wire tap
/// read it.
fn sent_nothing() -> ReplayLiveCount {
    ReplayLiveCount {
        sent_nothing: true,
        ..count(0, None)
    }
}

fn fact(
    routes: Vec<TransportReconciliationRoute>,
    count: ReplayLiveCount,
    ended: bool,
) -> LiveCountFact {
    LiveCountFact {
        key: (
            "req".to_owned(),
            relay(),
            ReplaySourceGeneration::from_raw_for_test(1),
        ),
        routes,
        since: 100,
        count,
        ended,
        placed: true,
        held: Vec::new(),
    }
}

/// The ranges `facts` would write now, one per count they settle.
fn durable(live: &LiveCoverage, facts: &[LiveCountFact]) -> Vec<Option<(u64, u64)>> {
    live.durable(facts)
        .into_iter()
        .map(|(_, range, _)| range)
        .collect()
}

/// The last second owed on the inbox at `now` after `facts`' tails, with no
/// released second.
fn inbox_owed_until(live: &LiveCoverage, facts: &[LiveCountFact], now: u64) -> u64 {
    live.tails(facts, &BTreeMap::new())
        .owed_until(&INBOX, &relay(), now)
}

/// A count proves only what is newer than the oldest event the client saw,
/// and never before the REQ's own `since`, however many events it holds: the
/// SDK may have dropped frames the relay sent. An empty count proves nothing
/// unless the wire showed its relay sent nothing.
#[test]
fn a_count_proves_only_above_its_oldest_event() {
    assert_eq!(live_boundary_since(100, &count(0, None)), None);
    assert_eq!(live_boundary_since(100, &sent_nothing()), Some(100));
    assert_eq!(live_boundary_since(100, &count(3, Some(150))), Some(151));
    assert_eq!(
        live_boundary_since(100, &count(500, Some(150))),
        Some(151),
        "the oldest second may hide more events"
    );
    assert_eq!(
        live_boundary_since(100, &count(3, Some(90))),
        Some(100),
        "never below the REQ's own since"
    );
}

/// The ledger holds only what the relay had stored when it ran the query:
/// through the second before the REQ went out, on every route its filter
/// carries. The open REQ vouches for the rest while it lasts, so nothing
/// after that is owed. A count is written once.
#[test]
fn a_durable_proof_stops_before_the_request_and_the_tail_runs_from_it() {
    let groups = vec![
        TransportReconciliationRoute::Group([1; 32]),
        TransportReconciliationRoute::Group([2; 32]),
    ];
    let facts = [fact(groups.clone(), count(2, Some(400)), false)];
    let mut live = LiveCoverage::opened_at(None);
    let written = live.durable(&facts);
    assert_eq!(written.len(), 1);
    assert_eq!(written[0].2, groups.iter().collect::<Vec<_>>());
    assert_eq!(written[0].1, Some((401, REQUESTED - 1)));
    let tails = live.tails(&facts, &BTreeMap::new());
    for route in &groups {
        assert_eq!(tails.owed_until(route, &relay(), 5_000), REQUESTED - 1);
        assert_eq!(
            tails.owed_until(route, &relay(), 500),
            500,
            "never past now"
        );
    }
    assert_eq!(
        tails.owed_until(&INBOX, &relay(), 5_000),
        5_000,
        "a route no REQ carries owes through now"
    );

    live.settled
        .entry(facts[0].key.clone())
        .or_default()
        .extend(groups.iter().cloned());
    assert!(durable(&live, &facts).is_empty(), "written once");
}

/// An empty count settles with nothing written, and its open REQ still
/// vouches from the request on.
#[test]
fn an_empty_count_proves_nothing_but_keeps_its_tail() {
    let facts = [fact(vec![INBOX], count(0, None), false)];
    let live = LiveCoverage::opened_at(None);
    assert_eq!(durable(&live, &facts), [None]);
    assert_eq!(inbox_owed_until(&live, &facts, 5_000), REQUESTED - 1);
}

/// A relay that sent no EVENT frame before its EOSE cut nothing, so its count
/// proves the REQ's whole window from its `since` to the second before the
/// request (mdk#2660: without this, every REQ a join restarts left each
/// quiet route a sliver of owed seconds). A REQ the relay pool sent again
/// still vouches only from its EOSE.
#[test]
fn a_count_whose_relay_sent_nothing_proves_its_whole_window() {
    let live = LiveCoverage::opened_at(None);
    let facts = [fact(vec![INBOX], sent_nothing(), false)];
    assert_eq!(durable(&live, &facts), [Some((100, REQUESTED - 1))]);
    assert_eq!(inbox_owed_until(&live, &facts, 5_000), REQUESTED - 1);

    let mut resent = sent_nothing();
    resent.live_from = REQUESTED + 400;
    let facts = [fact(vec![INBOX], resent, false)];
    assert_eq!(durable(&live, &facts), [Some((100, REQUESTED - 1))]);
    assert_eq!(inbox_owed_until(&live, &facts, 5_000), REQUESTED + 399);
}

/// A relay that said it held events back (NIP-67 `auth`, or `more` on an
/// empty reply; mdk#3689) may have withheld any of them, so neither what it
/// sent nor its silence covers a second: the count proves nothing, and its
/// open REQ vouches for nothing.
#[test]
fn a_withheld_count_proves_nothing_and_keeps_no_tail() {
    let live = LiveCoverage::opened_at(None);
    for count in [count(3, Some(400)), sent_nothing()] {
        let count = ReplayLiveCount {
            withheld: true,
            ..count
        };
        let facts = [fact(vec![INBOX], count, false)];
        assert_eq!(durable(&live, &facts), [None], "{count:?}");
        assert_eq!(inbox_owed_until(&live, &facts, 5_000), 5_000, "{count:?}");
    }
}

/// With every event it returned from the request on, the relay may have cut
/// what it stored after the request, so the tail starts past the oldest
/// event it returned. An older one means it sent everything stored since.
#[test]
fn a_reply_newer_than_its_request_starts_its_tail_past_the_oldest_event() {
    let live = LiveCoverage::opened_at(None);
    let newer = [fact(vec![INBOX], count(500, Some(1_200)), false)];
    assert_eq!(inbox_owed_until(&live, &newer, 5_000), 1_200);
    let older = [fact(vec![INBOX], count(500, Some(900)), false)];
    assert_eq!(inbox_owed_until(&live, &older, 5_000), REQUESTED - 1);
}

/// A REQ the relay pool sent again (on a reconnect, or after a kept
/// `CLOSED`) proves only to its stamp, which may be older than the resend,
/// but vouches only from its own EOSE, so the time the REQ was down stays
/// owed.
#[test]
fn a_resent_reqs_tail_starts_at_its_eose() {
    let resent = |events, oldest| {
        let mut count = count(events, oldest);
        count.live_from = REQUESTED + 400;
        [fact(vec![INBOX], count, false)]
    };
    let live = LiveCoverage::opened_at(None);
    let empty = resent(0, None);
    assert_eq!(durable(&live, &empty), [None]);
    assert_eq!(inbox_owed_until(&live, &empty, 5_000), REQUESTED + 399);

    let older = resent(3, Some(900));
    assert_eq!(durable(&live, &older), [Some((901, REQUESTED - 1))]);
    assert_eq!(inbox_owed_until(&live, &older, 5_000), REQUESTED + 399);

    let newer = resent(3, Some(REQUESTED + 600));
    assert_eq!(inbox_owed_until(&live, &newer, 5_000), REQUESTED + 600);
}

/// Two open REQs carrying a route each deliver what their relay stores from
/// their own start, so the earlier start stands.
#[test]
fn the_earliest_open_tail_on_a_route_stands() {
    let mut later = fact(vec![INBOX], count(0, None), false);
    later.key.0 = "later".to_owned();
    later.count.requested_at = REQUESTED + 100;
    later.count.live_from = REQUESTED + 100;
    let facts = [fact(vec![INBOX], count(0, None), false), later];
    let live = LiveCoverage::opened_at(None);
    assert_eq!(inbox_owed_until(&live, &facts, 5_000), REQUESTED - 1);
}

/// An ended generation is still written once but has no tail; a broken one
/// proves nothing and has no tail; unplaced input waits.
#[test]
fn ended_broken_and_unplaced_generations() {
    let mut live = LiveCoverage::opened_at(None);
    let ended = [fact(vec![INBOX], count(1, Some(50)), true)];
    assert_eq!(durable(&live, &ended), [Some((100, REQUESTED - 1))]);
    assert_eq!(inbox_owed_until(&live, &ended, 5_000), 5_000);

    let current = [fact(vec![INBOX], count(1, Some(50)), false)];
    live.broken
        .insert(current[0].key.clone(), super::Broken::All);
    assert!(durable(&live, &current).is_empty());
    assert_eq!(inbox_owed_until(&live, &current, 5_000), 5_000);

    let mut unplaced = fact(vec![INBOX], count(1, Some(50)), false);
    unplaced.placed = false;
    let unplaced = [unplaced];
    let fresh = LiveCoverage::opened_at(None);
    assert!(durable(&fresh, &unplaced).is_empty(), "waits for placement");
    assert_eq!(inbox_owed_until(&fresh, &unplaced, 5_000), 5_000);
}

/// Loss that names its routes breaks only those routes of a batched REQ's
/// generation: the other routes it carries keep their tail and their live
/// boundary. A later loss naming another route adds to what is broken, and
/// loss that names no routes breaks every one.
#[test]
fn loss_on_one_route_of_a_batched_request_breaks_only_that_route() {
    let healthy = TransportReconciliationRoute::Group([1; 32]);
    let lost = TransportReconciliationRoute::Group([2; 32]);
    let later = TransportReconciliationRoute::Group([3; 32]);
    let routes = vec![healthy.clone(), lost.clone(), later.clone()];
    let facts = [fact(routes.clone(), count(1, Some(50)), false)];
    let present = std::collections::HashMap::from([(facts[0].key.clone(), routes)]);
    let mut live = LiveCoverage::opened_at(None);
    let tail = |live: &LiveCoverage, route| {
        live.tails(&facts, &BTreeMap::new())
            .owed_until(route, &relay(), 5_000)
    };
    live.break_reached(&present, Some(std::slice::from_ref(&lost)));
    live.break_reached(&present, Some(std::slice::from_ref(&later)));
    assert_eq!(tail(&live, &healthy), REQUESTED - 1);
    assert_eq!(tail(&live, &lost), 5_000, "an earlier loss still holds");
    assert_eq!(tail(&live, &later), 5_000);
    let settling = live.durable(&facts);
    assert_eq!(settling.len(), 1);
    assert_eq!(settling[0].2, vec![&healthy]);

    live.break_reached(&present, None);
    assert_eq!(tail(&live, &healthy), 5_000);
    assert!(live.durable(&facts).is_empty());
}

/// The REQ will not deliver a released event again, so its tail starts just
/// past the newest second released on that route at or after the tail's
/// start. An earlier release, or none, leaves the start where the count put
/// it.
#[test]
fn the_tail_starts_past_released_seconds() {
    let route = |n| TransportReconciliationRoute::Group([n; 32]);
    let facts = [fact((1..=4).map(route).collect(), count(0, None), false)];
    let released = BTreeMap::from([
        (route(1), None),
        (route(2), Some(REQUESTED - 5)),
        (route(3), Some(REQUESTED)),
        (route(4), Some(REQUESTED + 5)),
    ]);
    let tails = LiveCoverage::opened_at(None).tails(&facts, &released);
    let owed = |n| tails.owed_until(&route(n), &relay(), 5_000);
    assert_eq!(owed(1), REQUESTED - 1, "nothing released");
    assert_eq!(owed(2), REQUESTED - 1, "released before the tail");
    assert_eq!(owed(3), REQUESTED, "released at its start");
    assert_eq!(owed(4), REQUESTED + 5, "released inside it");

    let empty_with_oldest = [fact(vec![INBOX], count(0, Some(REQUESTED + 50)), false)];
    assert_eq!(
        inbox_owed_until(&LiveCoverage::opened_at(None), &empty_with_oldest, 5_000),
        REQUESTED - 1,
        "count.events == 0 must fall back to live_from even when oldest is set"
    );
}

/// The runner's fence reads a count's emptiness and its oldest event: only a
/// non-empty count leaves capture debt below that event. A count its relay
/// cut at the page limit still leaves capture debt when the ledger owns it.
#[test]
fn a_count_fences_below_its_oldest_event_only_when_it_counted_one() {
    let groups = vec![TransportReconciliationRoute::Group([1; 32])];
    let counted = fact(groups.clone(), count(3, Some(150)), false).live_count();
    assert_eq!(counted.routes, groups);
    assert_eq!(counted.relay, relay());
    assert_eq!(counted.since, 100);
    assert_eq!(counted.oldest_seen, Some(150));
    let ended = fact(groups.clone(), count(3, Some(150)), true).live_count();
    assert_eq!(ended.oldest_seen, Some(150), "an ended count still fences");
    for empty in [count(0, None), count(0, Some(150))] {
        assert_eq!(
            fact(groups.clone(), empty, false).live_count().oldest_seen,
            None
        );
    }
    let cut = count(RELAY_REPLAY_PAGE_LIMIT, Some(150));
    assert_eq!(fact(groups, cut, false).live_count().oldest_seen, Some(150));
}

/// The adapter's hold is per group route: a fence names each of its group's
/// routes at the group's release point, and none for the inbox.
#[test]
fn a_fence_plan_names_each_group_route_and_never_the_inbox() {
    let ticket = ReplayFenceTicket::default();
    let fences = [
        LiveFence {
            routes: vec![
                TransportReconciliationRoute::Group([1; 32]),
                TransportReconciliationRoute::Group([2; 32]),
            ],
            release_before: 40,
        },
        LiveFence {
            routes: vec![INBOX],
            release_before: 50,
        },
    ];
    let plan = fence_plan(ticket, &fences);
    assert_eq!(plan.ticket, ticket);
    assert_eq!(
        plan.fences
            .iter()
            .map(|fence| (fence.route, fence.release_before))
            .collect::<Vec<_>>(),
        [([1; 32], 40), ([2; 32], 40)]
    );
}

/// A route whose group's live frames a fence holds waits for its live
/// boundary until they are released; the count's other routes are written
/// meanwhile, and each route is written once.
#[test]
fn a_held_route_waits_while_its_counts_other_routes_are_written() {
    let first = TransportReconciliationRoute::Group([1; 32]);
    let second = TransportReconciliationRoute::Group([2; 32]);
    let mut held = fact(
        vec![first.clone(), second.clone()],
        count(2, Some(400)),
        false,
    );
    held.held = vec![first.clone()];
    let facts = [held];
    let mut live = LiveCoverage::opened_at(None);
    let written = live.durable(&facts);
    assert_eq!(written.len(), 1);
    assert_eq!(written[0].1, Some((401, REQUESTED - 1)));
    assert_eq!(written[0].2, [&second]);
    live.settled
        .entry(facts[0].key.clone())
        .or_default()
        .insert(second.clone());
    assert!(durable(&live, &facts).is_empty(), "the held route waits");
    assert_eq!(
        live.tails(&facts, &BTreeMap::new())
            .owed_until(&first, &relay(), 5_000),
        REQUESTED - 1,
        "its tail stands, so only capture debt is owed"
    );

    let released = [fact(
        vec![first.clone(), second],
        count(2, Some(400)),
        false,
    )];
    let written = live.durable(&released);
    assert_eq!(written.len(), 1);
    assert_eq!(written[0].2, [&first], "only the released route");
}

/// Owe every current route its retained window, as startup history does, so
/// any unproved second shows as debt.
fn owe_retained_window(fixture: &Fixture) {
    fixture
        .storage
        .app_storage()
        .widen_recovery_coverage_goals(
            &routes(&fixture.client),
            retention_floor(unix_now_seconds()),
            storage_sqlite::CopyFloorReason::Clamp,
        )
        .unwrap();
}

/// Where the relay's live boundary on `route` ends.
fn live_until(fixture: &Fixture, route: &TransportReconciliationRoute) -> Option<u64> {
    fixture
        .storage
        .app_storage()
        .recovery_coverage_ranges(route, &relay())
        .unwrap()
        .iter()
        .filter(|proved| proved.proof == RecoveryCoverageProof::LiveBoundary)
        .map(|proved| proved.range.until_seconds)
        .max()
}

fn group_route(fixture: &Fixture) -> TransportReconciliationRoute {
    super::scenario_tests::group_route(routes(&fixture.client))
}

/// The group's live REQ and the endpoint it was issued on.
async fn group_request(fixture: &Fixture) -> (String, String) {
    let observation = fixture.client.adapter.replay_admission().await;
    observation
        .sources()
        .find(|source| source.group_routes().next().is_some())
        .and_then(|source| {
            let endpoint = source.endpoints().next()?;
            Some((
                source.id().to_owned(),
                endpoint.endpoint().as_str().to_owned(),
            ))
        })
        .expect("the group's live REQ")
}

/// One healthy generation vouches to now without a new EOSE: an idle,
/// connected account owes nothing over hours. The ledger itself holds only
/// what the EOSE proved, up to the request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idle_connected_account_grows_no_debt_over_hours() {
    let opened = unix_now_seconds();
    let fixture = fixture().await;
    let activated = unix_now_seconds();
    owe_retained_window(&fixture);
    let later = activated + 6 * HOUR;
    for route in routes(&fixture.client) {
        assert!(!owed(&fixture, &route, later).await, "the tail vouches");
        let until = live_until(&fixture, &route).expect("a live boundary");
        assert!(
            opened <= until + 1 && until < activated,
            "{opened} {until} {activated}"
        );
    }
}

/// A tail stands only on what the relay client reports when asked: a
/// reconnect it has not reported (the adapter saw no `Disconnected`, no new
/// boundary) leaves every route owed at once, and the earlier proof stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tail_lapses_when_the_client_reports_another_connection() {
    let fixture = fixture().await;
    owe_retained_window(&fixture);
    let later = unix_now_seconds() + HOUR;
    for route in routes(&fixture.client) {
        assert!(!owed(&fixture, &route, later).await, "the tail vouches");
    }
    fixture
        .relay
        .connection_attempt
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    for route in routes(&fixture.client) {
        assert!(owed(&fixture, &route, later).await, "{route:?}");
        assert!(live_until(&fixture, &route).is_some(), "the proof stays");
    }
}

/// The adapter can end a generation while the recorder writes the ledger (a
/// `CLOSED` or reconnect it processes meanwhile): a tail stands only on what
/// the adapter still reports after the write, not on the look before it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tail_lapses_when_the_connection_changes_during_the_write() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut fixture = fixture().await;
    owe_retained_window(&fixture);
    // Activate a fresh unsettled generation and release its live fence without
    // recording coverage yet, so `live_tails` actually writes non-empty slices
    // and executes the post-write second adapter observation.
    super::scenario_tests::reactivate_client(&mut fixture.client).await;
    let read = fixture.client.recovery_runner_live_counts().await;
    fixture.client.fence_live_frames(read.ticket, &[]).await;

    let app = fixture.storage.app_storage();
    let later = unix_now_seconds() + HOUR;
    let reads = || fixture.relay.connection_reads.load(SeqCst);
    let per_look = reads_per_observation(&fixture).await;
    assert!(per_look > 0, "a look asks the client about each open count");
    // The recorder's first look sees the connection; every read after it
    // (the post-write second observation) sees the next one.
    let before_write = reads();
    fixture
        .relay
        .reconnect_at_read
        .store(before_write + per_look + 1, SeqCst);
    let tails = fixture.client.live_tails(&app, later).await;
    assert_eq!(
        reads() - before_write,
        2 * per_look,
        "non-empty coverage write must observe the adapter twice (pre- and post-write)"
    );
    for route in routes(&fixture.client) {
        assert_eq!(
            tails.owed_until(&route, &relay(), later),
            later,
            "{route:?}"
        );
        assert!(live_until(&fixture, &route).is_some(), "the proof stays");
    }
}

/// A counted group's live frames wait for the runner's answer: after a
/// reconnect the group is held from the EOSE, its new live boundary waits, so
/// the gap since its last one stays owed, while the inbox REQ's boundary is
/// written. Once the runner answers with no fence, the group's boundary is
/// written too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fenced_groups_boundary_waits_for_the_runners_answer() {
    let mut fixture = fixture().await;
    owe_retained_window(&fixture);
    let app = fixture.storage.app_storage();
    let group = group_route(&fixture);
    let first = live_until(&fixture, &group).expect("the first boundary");
    let read = fixture.client.recovery_runner_live_counts().await;
    assert!(
        read.held.is_empty(),
        "the fixture's runner answer released it"
    );
    // The next request goes out in a later second, so a gap exists.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    super::scenario_tests::reactivate_client(&mut fixture.client).await;

    let read = fixture.client.recovery_runner_live_counts().await;
    assert_eq!(read.held.iter().collect::<Vec<_>>(), [&group]);
    let counted = read
        .counts
        .iter()
        .find(|count| count.routes.contains(&group))
        .expect("the group's count");
    assert_eq!(counted.oldest_seen, Some(STORED_AT));
    let later = unix_now_seconds() + HOUR;
    let _ = fixture.client.live_tails(&app, later).await;
    assert_eq!(live_until(&fixture, &group), Some(first), "the group waits");
    assert!(
        live_until(&fixture, &INBOX) > Some(first),
        "the inbox is written"
    );
    assert!(owed(&fixture, &group, later).await, "the gap stays owed");

    fixture.client.fence_live_frames(read.ticket, &[]).await;
    assert!(
        fixture
            .client
            .recovery_runner_live_counts()
            .await
            .held
            .is_empty()
    );
    assert!(
        !owed(&fixture, &group, later).await,
        "the boundary is written"
    );
    assert!(live_until(&fixture, &group) > Some(first));
}

/// An EOSE with no event before it proves nothing durable, so the account
/// owes what its REQs replayed even while they stay open; only the tail from
/// the request on is not owed. Phase 2 counted any admitted boundary as
/// covered, a silently truncated one too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_empty_count_proves_nothing() {
    let fixture = fixture_with_stored(None).await;
    let activated = unix_now_seconds();
    owe_retained_window(&fixture);
    let app = fixture.storage.app_storage();
    let later = activated + HOUR;
    let tails = fixture.client.live_tails(&app, later).await;
    for route in routes(&fixture.client) {
        assert_eq!(live_until(&fixture, &route), None);
        let until = tails.owed_until(&route, &relay(), later);
        assert!(until < activated, "the tail runs from the request");
        assert!(owed(&fixture, &route, later).await);
    }
}

/// The relay closing the group's REQ ends that generation's tail: the time
/// since its request is owed while the open inbox REQ still vouches. The
/// next generation's EOSE proves the gap only when it counted an event older
/// than the gap.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_closed_req_ends_its_tail_and_the_next_eose_proves_the_gap() {
    for stored in [Some(STORED_AT), None] {
        let mut fixture = fixture().await;
        owe_retained_window(&fixture);
        let group = group_route(&fixture);
        let (id, endpoint) = group_request(&fixture).await;
        // An unclassified refusal: the relay drops the REQ for good.
        fixture
            .relay
            .close_subscription(
                &cgka_traits::TransportEndpoint(endpoint),
                &id,
                "request refused",
            )
            .await;
        let later = unix_now_seconds() + HOUR;
        assert!(
            owed(&fixture, &group, later).await,
            "the closed tail is owed"
        );
        assert!(
            !owed(&fixture, &INBOX, later).await,
            "the inbox REQ vouches"
        );

        *fixture.relay.stored_before_eose.lock().unwrap() = stored;
        // The next request goes out in a later second, so a gap exists.
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        reactivate(&mut fixture).await;
        assert_eq!(
            owed(&fixture, &group, later).await,
            stored.is_none(),
            "the reconnect's EOSE proves the gap only above an event it counted"
        );
    }
}

async fn assert_reactivated(fixture: &mut Fixture) {
    reactivate(fixture).await;
    let now = unix_now_seconds();
    for route in routes(&fixture.client) {
        assert!(
            !owed(fixture, &route, now).await,
            "the new generation proves it"
        );
    }
}

/// A reopened session gives no tail to a generation an earlier session of
/// the account saw begin, since loss imported between the two is behind its
/// first mark. Its own activation's generations prove the time since.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reopened_session_trusts_only_generations_it_saw_begin() {
    let mut fixture = fixture().await;
    let before = unix_now_seconds();
    fixture
        .client
        .record_native_coverage_at(&fixture.storage.app_storage(), before)
        .await;
    let marmot = fixture.client.app.clone();
    drop(fixture.client);
    // Opened on the same relay plane without activating: the shared adapter
    // still reports the earlier session's REQs.
    fixture.client = marmot
        .local_client_with_relay_plane("alice", &marmot.inner.relay_plane.clone(), None)
        .await
        .unwrap();
    owe_retained_window(&fixture);
    let later = before + HOUR;
    for route in routes(&fixture.client) {
        assert!(owed(&fixture, &route, later).await);
        assert!(live_until(&fixture, &route).is_some_and(|until| until < before));
    }

    assert_reactivated(&mut fixture).await;
}

/// Loss during a generation leaves its seconds owed: the generation it may
/// have reached has no tail again. The next generation's EOSE proves the
/// range again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loss_during_a_generation_leaves_its_seconds_owed() {
    let mut fixture = fixture().await;
    let app = fixture.storage.app_storage();
    let floor = unix_now_seconds().saturating_sub(30);
    app.record_account_recovery_loss_bounded(
        "alice",
        storage_sqlite::RecoveryLossCause::Queue,
        41,
        3,
        unix_now_seconds(),
        Some(floor),
    )
    .unwrap();
    fixture.client.synchronize_recovery_loss(&app).unwrap();
    let later = unix_now_seconds() + HOUR;
    for route in routes(&fixture.client) {
        assert!(owed(&fixture, &route, later).await);
        assert!(live_until(&fixture, &route).is_none_or(|until| until < floor));
        assert!(
            !app.recovery_coverage_covers(&route, &[relay()], floor, floor)
                .unwrap(),
            "the loss's seconds stay owed"
        );
    }

    assert_reactivated(&mut fixture).await;
}

/// A receipt released under an open REQ is not delivered again by it, so the
/// tail starts past its second and everything up to it is owed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_released_second_stays_owed_under_the_tail() {
    let fixture = fixture().await;
    let app = fixture.storage.app_storage();
    let group = group_route(&fixture);
    // At or after the request: inside the tail.
    let sent = unix_now_seconds();
    release_receipt(&fixture, &app, &group, [0xfb; 32], sent);
    let later = sent + 6 * HOUR;
    let tails = fixture.client.live_tails(&app, later).await;
    assert_eq!(tails.owed_until(&group, &relay(), later), sent);
    assert!(owed(&fixture, &group, later).await);
    assert!(
        !app.recovery_coverage_covers(&group, &[relay()], sent, sent)
            .unwrap()
    );
    assert!(
        !owed(&fixture, &INBOX, later).await,
        "the inbox does not carry it"
    );
}

/// Another process sharing the database can delete a released second, by its
/// own retention pruning for one, without moving any counter this process
/// keeps. The next observation still reads the ledger again, so the tail goes
/// back over the second instead of owing it for good (mdk#4625).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_released_second_another_process_deletes_returns_to_the_tail() {
    let fixture = fixture().await;
    let app = fixture.storage.app_storage();
    let group = group_route(&fixture);
    let sent = unix_now_seconds();
    release_receipt(&fixture, &app, &group, [0xfa; 32], sent);
    let later = sent + 6 * HOUR;
    let tails = fixture.client.live_tails(&app, later).await;
    assert_eq!(tails.owed_until(&group, &relay(), later), sent);

    // A bare connection has none of the TEMP triggers behind this process's
    // counters, exactly like a connection another process opened.
    let deleted = fault_connection(&fixture.client)
        .execute("DELETE FROM account_recovery_coverage_released", [])
        .unwrap();
    assert_eq!(deleted, 1, "the other process deletes the released second");

    let tails = fixture.client.live_tails(&app, later).await;
    assert!(
        tails.owed_until(&group, &relay(), later) < sent,
        "a deleted released second must not keep holding the tail back"
    );
}

/// A route that joins after the bounds were read brings its own released
/// seconds along. Joining moves nothing in the ledger, so only its absence
/// from the kept bounds says it has to be read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_route_that_joins_after_the_bounds_were_read_brings_its_released_second() {
    let fixture = fixture().await;
    let app = fixture.storage.app_storage();
    let group = group_route(&fixture);
    let sent = unix_now_seconds();
    release_receipt(&fixture, &app, &group, [0xf9; 32], sent);

    let before_joining = CachedReleasedBounds::read(&app, None, &[INBOX].into())
        .unwrap()
        .expect("the ledger stands still");
    assert_eq!(before_joining.bounds, [(INBOX, None)].into());

    let joined = [INBOX, group.clone()].into();
    let after_joining = CachedReleasedBounds::read(&app, Some(before_joining), &joined)
        .unwrap()
        .expect("the ledger stands still");
    assert_eq!(
        after_joining.bounds,
        [(INBOX, None), (group, Some(sent))].into()
    );
}

thread_local! {
    /// What another connection does just before each of the observation's
    /// reads of the released bounds, the first after its changed-route scan.
    static BEFORE_BOUND_READS: std::cell::RefCell<std::collections::VecDeque<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
}

fn run_before_bound_read(event: rusqlite::trace::TraceEvent<'_>) {
    let rusqlite::trace::TraceEvent::Stmt(_, sql) = event else {
        return;
    };
    if sql.contains("SELECT EXISTS(SELECT 1 FROM account_recovery_coverage_released)")
        && let Some(write) = BEFORE_BOUND_READS.with(|writes| writes.borrow_mut().pop_front())
    {
        write();
    }
}

/// `live_tails` at `now`, with the first of `writes` committed between its
/// changed-route scan and its bound read, and each later one before the next
/// time it reads the bounds again.
async fn live_tails_around(
    fixture: &Fixture,
    app: &storage_sqlite::SqliteAppStorage,
    now: u64,
    writes: Vec<Box<dyn FnOnce()>>,
) -> super::LiveTails {
    use rusqlite::trace::TraceEventCodes;

    // Loss on the inbox, through this process's own connection, is what makes
    // a warm cache scan for changed routes and read a bound again. The scan
    // names the inbox alone.
    app.uncover_recovery_coverage(&[INBOX], now, storage_sqlite::CopyFloorReason::Loss)
        .unwrap();
    BEFORE_BOUND_READS.with(|slot| *slot.borrow_mut() = writes.into());
    fixture
        .storage
        .trace_queries_for_test(
            TraceEventCodes::SQLITE_TRACE_STMT,
            Some(run_before_bound_read),
        )
        .unwrap();
    let tails = fixture.client.live_tails(app, now).await;
    fixture
        .storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    assert!(
        BEFORE_BOUND_READS.with(|writes| writes.borrow().is_empty()),
        "every write must land before a bound read"
    );
    tails
}

/// A second connection to the fixture's account, as another process holds.
fn sibling_storage(
    fixture: &Fixture,
    app: &storage_sqlite::SqliteAppStorage,
) -> storage_sqlite::SqliteAccountStorage {
    let sibling = crate::MarmotApp::with_relays_and_config(
        fixture._dir.path(),
        vec![RELAY.to_owned()],
        crate::MarmotAppConfig::white_noise(),
    )
    .account_storage("alice")
    .unwrap();
    assert!(
        !sibling.app_storage().shares_connection_with(app),
        "the sibling must commit through a second connection"
    );
    sibling
}

/// Another process can commit after the changed-route scan, on a route the
/// scan did not name. The same observation still uses what that commit left:
/// a second it released is owed at once, and one it deleted no longer holds
/// the tail back. Its commit wakes nobody here, so the next observation could
/// be a long way off (mdk#4625).
// Needs one thread: the hook that commits mid-read is thread-local to the reads it interrupts.
#[tokio::test]
async fn a_commit_between_the_scan_and_the_bound_read_moves_the_same_tail() {
    use cgka_traits::storage::MessageStorage;

    let fixture = fixture().await;
    let app = fixture.storage.app_storage();
    let group = group_route(&fixture);
    let sent = unix_now_seconds();
    let later = sent + 6 * HOUR;
    let sibling = sibling_storage(&fixture, &app);
    let receipt = receipt(&fixture, &app, &group, [0xfb; 32], sent);
    let tails = fixture.client.live_tails(&app, later).await;
    assert!(
        tails.owed_until(&group, &relay(), later) < sent,
        "the tail covers the second before its release"
    );

    let release = move || sibling.release_message_for_replay(&receipt).unwrap();
    let tails = live_tails_around(&fixture, &app, later, vec![Box::new(release)]).await;
    assert_eq!(
        tails.owed_until(&group, &relay(), later),
        sent,
        "the observation the release landed in already owes the second"
    );

    let other_process = fault_connection(&fixture.client);
    let delete = move || {
        let deleted = other_process
            .execute("DELETE FROM account_recovery_coverage_released", [])
            .unwrap();
        assert_eq!(deleted, 1, "the other process deletes the released second");
    };
    let tails = live_tails_around(&fixture, &app, later, vec![Box::new(delete)]).await;
    assert!(
        tails.owed_until(&group, &relay(), later) < sent,
        "the observation the delete landed in already covers the second again"
    );
}

/// An observation whose ledger moves during every one of its bound reads
/// keeps no tail, so nothing it could not check is left out of replay. The
/// next one reads a ledger that stands still and has its tail back.
// Needs one thread: the hook that commits mid-read is thread-local to the reads it interrupts.
#[tokio::test]
async fn an_observation_whose_ledger_never_stands_still_keeps_no_tail() {
    let fixture = fixture().await;
    let app = fixture.storage.app_storage();
    let group = group_route(&fixture);
    let later = unix_now_seconds() + 6 * HOUR;
    let settled = fixture.client.live_tails(&app, later).await;
    let covered_from = settled.owed_until(&group, &relay(), later);
    assert!(covered_from < later, "the group starts with a tail");

    let sibling = sibling_storage(&fixture, &app).app_storage();
    let writes = (0..super::RELEASED_BOUNDS_READS)
        .map(|_| {
            let sibling = sibling.clone();
            Box::new(move || {
                sibling
                    .uncover_recovery_coverage(
                        &[INBOX],
                        later,
                        storage_sqlite::CopyFloorReason::Loss,
                    )
                    .unwrap();
            }) as Box<dyn FnOnce()>
        })
        .collect();
    let tails = live_tails_around(&fixture, &app, later, writes).await;
    assert_eq!(
        tails.owed_until(&group, &relay(), later),
        later,
        "bounds that never matched the ledger prove nothing"
    );

    let tails = fixture.client.live_tails(&app, later).await;
    assert_eq!(tails.owed_until(&group, &relay(), later), covered_from);
}

/// A count that fences a group after the owner already synchronized its
/// generation still wakes the runner. The owner can authorize a new
/// generation before its EOSE arrives; the EOSE then arms the group's fence
/// in that same generation, and only the runner's answer lets the group's
/// live frames go. Without the wake an otherwise idle account held them for
/// good (mdk#3333).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fence_armed_after_its_generation_synchronized_wakes_the_runner() {
    let mut fixture = fixture().await;
    let group = group_route(&fixture);
    fixture.relay.hold_replies(Some(crate::tests::every_reply));
    fixture.client.prepare_transport().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            fixture.client.synchronize_native_replay().await.unwrap();
            let generation = fixture.client.adapter.replay_admission().await.generation();
            if fixture
                .client
                .recovery_owner
                .native_replay_authorizes(generation)
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the owner authorizes the new generation before its EOSE");
    let generation = fixture.client.adapter.replay_admission().await.generation();
    let mut wake = fixture.client.routing.recovery_runner_wake().subscribe();
    wake.borrow_and_update();

    fixture.relay.answer_held_replies().await;
    let read = fixture.client.recovery_runner_live_counts().await;
    assert_eq!(
        read.held.iter().collect::<Vec<_>>(),
        [&group],
        "the late EOSE fences the group"
    );
    assert_eq!(
        fixture.client.adapter.replay_admission().await.generation(),
        generation,
        "in the generation the owner already synchronized"
    );
    fixture.client.synchronize_native_replay().await.unwrap();
    assert!(
        wake.has_changed().unwrap(),
        "the runner is woken to answer the fence"
    );
}

/// `live_state` returns the live tails and fence counts from the same
/// observation both when new boundaries are written and on steady-state
/// follow-up turns when no slices are written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_state_returns_consistent_tails_and_counts_on_write_and_steady_state() {
    let mut fixture = fixture().await;
    owe_retained_window(&fixture);
    let app = fixture.storage.app_storage();
    let group = group_route(&fixture);
    let later = unix_now_seconds() + HOUR;

    super::scenario_tests::reactivate_client(&mut fixture.client).await;
    let client = &fixture.client;
    let reads = || {
        fixture
            .relay
            .connection_reads
            .load(std::sync::atomic::Ordering::SeqCst)
    };
    let before_probe = reads();
    let held = client.recovery_runner_live_counts().await;
    let per_look = reads() - before_probe;
    assert!(per_look > 0);
    assert!(held.held.contains(&group));
    client
        .history_recovery
        .state
        .live_coverage
        .lock()
        .await
        .settled
        .clear();

    // Queue the fence answer between the two adapter reads. The inbox can
    // write its boundary while the group still waits for the answer.
    let guard = client.adapter.replay_admission().await;
    let barrier = client.enable_live_fences();
    let state = client.live_state(&app, later);
    let release = client.fence_live_frames(held.ticket, &[]);
    tokio::pin!(barrier, state, release);
    assert!(futures::poll!(&mut barrier).is_pending());
    assert!(futures::poll!(&mut state).is_pending());
    assert!(futures::poll!(&mut release).is_pending());
    drop(guard);
    barrier.await;
    // The queued writer blocks the second read. Leave it unpolled until
    // the first read has observed the still-held group.
    let before_write = reads();
    assert!(futures::poll!(&mut state).is_pending());
    assert_eq!(reads() - before_write, per_look);
    release.await;
    let (first_tails, first_read) = state.await;
    assert_eq!(reads() - before_write, 2 * per_look);
    assert!(
        first_read.held.is_empty(),
        "the post-write read sees the release"
    );
    let expected_read = fixture.client.recovery_runner_live_counts().await;
    assert!(
        !first_read.counts.is_empty(),
        "live_state captured admitted live counts"
    );
    assert!(
        first_read == expected_read,
        "live_state returns the same ticket, held routes, and LiveCount entries as recovery_runner_live_counts"
    );
    assert!(
        first_tails.owed_until(&group, &relay(), later) < later,
        "standing tail present on initial observation"
    );

    // The next write settles the released group. No slices remain after it.
    let (released_tails, released_read) = client.live_state(&app, later).await;
    assert_eq!(released_tails, first_tails);
    assert!(released_read == first_read);
    let (steady_tails, steady_read) = fixture.client.live_state(&app, later).await;
    assert_eq!(steady_tails, first_tails);
    assert!(
        steady_read == first_read,
        "steady-state live_state preserves exact ticket, held routes, and LiveCount entries"
    );
}

async fn live_coverage(client: &AppClient) -> tokio::sync::MutexGuard<'_, LiveCoverage> {
    client.history_recovery.state.live_coverage.lock().await
}

async fn reset_live_coverage(client: &AppClient) {
    let mut live = live_coverage(client).await;
    live.settled.clear();
    live.tails = Default::default();
}

async fn reads_per_observation(fixture: &Fixture) -> usize {
    let reads = || {
        fixture
            .relay
            .connection_reads
            .load(std::sync::atomic::Ordering::SeqCst)
    };
    let before = reads();
    let _ = observe_live_counts(&fixture.client.adapter.replay_admission().await, true);
    reads() - before
}

/// When `record_native_coverage_observing` has no coverage slices to write:
/// - It acquires `adapter.replay_admission()` once (skipping both the write
///   transaction and the second adapter observation), while a non-empty write
///   still observes twice.
/// - It keeps the post-read `recovery_coverage_lost_since(mark)` check so loss
///   imported during the first observation still breaks affected routes' tails
///   and withholds marking affected `durable` entries as settled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_slice_live_coverage_fast_path_skips_second_observation_and_honors_mid_observation_loss()
 {
    use std::sync::atomic::Ordering::SeqCst;

    // Part A: steady-state empty slices -> 1 observation; fresh unsettled
    // non-empty slices -> 2 observations.
    let mut fixture = fixture().await;
    owe_retained_window(&fixture);
    let app = fixture.storage.app_storage();
    let later = unix_now_seconds() + HOUR;
    let reads = |fixture: &Fixture| fixture.relay.connection_reads.load(SeqCst);
    let per_look = reads_per_observation(&fixture).await;
    assert!(per_look > 0);

    let before_steady = reads(&fixture);
    let steady_tails = fixture.client.live_tails(&app, later).await;
    assert_eq!(
        reads(&fixture) - before_steady,
        per_look,
        "empty-slice observation must acquire adapter.replay_admission() only once"
    );
    for route in routes(&fixture.client) {
        assert!(
            steady_tails.owed_until(&route, &relay(), later) < later,
            "empty-slice fast path keeps standing tail for {route:?}"
        );
    }

    // Fresh unsettled generation with non-empty slices must observe twice.
    super::scenario_tests::reactivate_client(&mut fixture.client).await;
    let read = fixture.client.recovery_runner_live_counts().await;
    fixture.client.fence_live_frames(read.ticket, &[]).await;
    let before_write = reads(&fixture);
    let write_tails = fixture.client.live_tails(&app, later).await;
    assert_eq!(
        reads(&fixture) - before_write,
        2 * per_look,
        "non-empty coverage write must still observe adapter.replay_admission() twice"
    );
    for route in routes(&fixture.client) {
        assert!(
            write_tails.owed_until(&route, &relay(), later) < later,
            "non-empty coverage write must keep standing tail for {route:?}"
        );
    }

    // Part B: empty-count generation (`durable` non-empty with `range == None`,
    // so `slices.is_empty()`), with routed loss imported DURING the first
    // `replay_admission()` observation.
    let fixture = fixture_with_stored(None).await;
    let app = fixture.storage.app_storage();
    let group = group_route(&fixture);
    let floor = unix_now_seconds().saturating_sub(30);
    // `fixture_with_stored` ran `synchronize_native_replay` during setup, which
    // already settled the empty counts; clear `live.settled` so this call has
    // unsettled `durable` entries with `range == None` (`slices.is_empty()`).
    live_coverage(&fixture.client).await.settled.clear();
    let per_look = reads_per_observation(&fixture).await;
    assert!(per_look > 0);

    let loss_app = app.clone();
    let lost_group = group.clone();
    *fixture.relay.on_connection_read.lock().unwrap() = Some(Box::new(move || {
        loss_app
            .uncover_recovery_coverage(
                std::slice::from_ref(&lost_group),
                floor,
                storage_sqlite::CopyFloorReason::Loss,
            )
            .unwrap();
    }));
    let before_routed = reads(&fixture);
    let tails = fixture.client.live_tails(&app, later).await;
    assert_eq!(
        reads(&fixture) - before_routed,
        per_look,
        "empty-slice observation with mid-observation loss still observes adapter once"
    );
    assert_eq!(
        tails.owed_until(&group, &relay(), later),
        later,
        "mid-observation routed loss must break the affected route's tail"
    );
    assert!(
        tails.owed_until(&INBOX, &relay(), later) < later,
        "unaffected route keeps its tail on routed mid-observation loss"
    );
    {
        let live = live_coverage(&fixture.client).await;
        assert!(
            !live.settled.values().any(|routes| routes.contains(&group)),
            "mid-observation loss must prevent marking the affected durable route settled"
        );
        assert!(
            live.settled.values().any(|routes| routes.contains(&INBOX)),
            "unaffected durable route still settles"
        );
    }

    // Part C: account-wide loss imported DURING an empty-slice observation
    // breaks every route's tail and marks zero durable routes settled.
    let fixture = fixture_with_stored(None).await;
    let app = fixture.storage.app_storage();
    let all_routes = routes(&fixture.client);
    let floor = unix_now_seconds().saturating_sub(30);
    live_coverage(&fixture.client).await.settled.clear();
    let per_look = reads_per_observation(&fixture).await;

    let loss_app = app.clone();
    let import_routes = all_routes
        .iter()
        .map(|route| storage_sqlite::RecoveryLossImportRoute {
            route: route.clone(),
            required_relays: vec![relay()],
        })
        .collect::<Vec<_>>();
    *fixture.relay.on_connection_read.lock().unwrap() = Some(Box::new(move || {
        let now = unix_now_seconds();
        loss_app
            .record_account_recovery_loss_bounded(
                "alice",
                storage_sqlite::RecoveryLossCause::Queue,
                91,
                1,
                now,
                Some(floor),
            )
            .unwrap();
        loss_app
            .import_recovery_loss_to_ledger(
                "alice",
                &storage_sqlite::RecoveryLossImportInput {
                    routes: &import_routes,
                    retention_floor_seconds: retention_floor(now),
                    now_seconds: now,
                },
            )
            .unwrap();
    }));
    let before_wide = reads(&fixture);
    let tails = fixture.client.live_tails(&app, later).await;
    assert_eq!(reads(&fixture) - before_wide, per_look);
    for route in &all_routes {
        assert_eq!(
            tails.owed_until(route, &relay(), later),
            later,
            "mid-observation account-wide loss must break every route's tail ({route:?})"
        );
    }
    let live = live_coverage(&fixture.client).await;
    assert!(
        live.settled.is_empty(),
        "mid-observation account-wide loss must not mark any durable entry settled"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn observe_live_counts_requires_both_placement_flags_and_masks_unvouched_sent_nothing() {
    use std::sync::atomic::Ordering::SeqCst;

    let (_dir, relay_mock, app) = scripted_app(
        vec![RELAY.into()],
        crate::MarmotAppConfig::white_noise(),
        None,
    );
    relay_mock.vouch_sent_nothing.store(true, SeqCst);
    relay_mock.connect_relays(&[RELAY]).await;
    let mut client = client_on_app_relay_plane(&app, "alice").await;
    await_admission(&mut client, true)
        .await
        .expect("inbox source reaches admission");

    let mut observation = client.adapter.replay_admission().await;
    assert!(!observation.pending && !observation.spill_pending);

    let (placed, vouched_facts, _) = observe_live_counts(&observation, true);
    assert!(placed);
    assert!(!vouched_facts.is_empty());
    assert!(
        vouched_facts.iter().all(|fact| fact.count.sent_nothing),
        "vouched observation must keep sent_nothing"
    );

    let (_, unvouched_facts, _) = observe_live_counts(&observation, false);
    assert_eq!(unvouched_facts.len(), vouched_facts.len());
    assert!(
        unvouched_facts.iter().all(|fact| !fact.count.sent_nothing),
        "unvouched observation must mask sent_nothing"
    );

    observation.pending = true;
    observation.spill_pending = false;
    assert!(!observe_live_counts(&observation, true).0);

    observation.pending = false;
    observation.spill_pending = true;
    assert!(!observe_live_counts(&observation, true).0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn record_native_coverage_honors_delivery_loss_guards_and_matches_streaming_fact_keys() {
    use std::sync::atomic::Ordering::SeqCst;

    let (_dir, relay_mock, app_handle) = scripted_app(
        vec![RELAY.into()],
        crate::MarmotAppConfig::white_noise(),
        Some(Duration::from_secs(60)),
    );
    *relay_mock.stored_before_eose.lock().unwrap() = Some(STORED_AT);
    set_recent_cursor(&app_handle);
    relay_mock.connect_relays(&[RELAY]).await;
    let mut client = client_on_app_relay_plane(&app_handle, "alice").await;
    await_admission(&mut client, true)
        .await
        .expect("inbox source reaches admission");

    let app = app_handle.account_storage("alice").unwrap().app_storage();
    let later = unix_now_seconds() + HOUR;
    app.widen_recovery_coverage_goals(
        &[INBOX],
        retention_floor(unix_now_seconds()),
        storage_sqlite::CopyFloorReason::Clamp,
    )
    .unwrap();
    let reads = || relay_mock.connection_reads.load(SeqCst);
    let before_probe = reads();
    let probe_facts = observe_live_counts(&client.adapter.replay_admission().await, true).1;
    let per_look = reads() - before_probe;
    assert_eq!(probe_facts.len(), 1, "inbox-only client has one live fact");
    assert!(per_look > 0);

    // Part A: non-empty slice write on a single-fact inbox client must match `now.key == fact.key`
    // and establish a standing tail.
    reset_live_coverage(&client).await;
    let before_part_a = reads();
    let tails = client.live_tails(&app, later).await;
    assert_eq!(
        reads() - before_part_a,
        2 * per_look,
        "initial unsettled slice must enter the non-empty write path and observe twice"
    );
    assert!(
        tails.owed_until(&INBOX, &relay(), later) < later,
        "single-fact non-empty write must establish inbox tail via exact key match"
    );

    // Part B: early loss guard before durable slice calculation returns before slice writes or 2nd look.
    reset_live_coverage(&client).await;
    client.delivery_overflow_recovery_pending = true;
    let before_part_b = reads();
    let tails_b = client.live_tails(&app, later).await;
    assert_eq!(
        reads() - before_part_b,
        per_look,
        "early delivery_loss_blocks_cursor guard must skip slice write and 2nd observation"
    );
    assert!(live_coverage(&client).await.settled.is_empty());
    assert_eq!(
        tails_b.owed_until(&INBOX, &relay(), later),
        later,
        "early delivery_loss_blocks_cursor guard must leave inbox tail unset"
    );
    client.delivery_overflow_recovery_pending = false;

    // Part C: loss starting during the post-write observation triggers the second guard even when
    // slices were written and `input_placed` stayed true.
    let before_part_c = reads();
    let adapter = client.adapter.clone();
    *relay_mock.on_connection_read_at.lock().unwrap() = Some((
        before_part_c + per_look + 1,
        Box::new(move || {
            adapter.restore_delivery_overflow_guard(99);
        }),
    ));
    let tails_c = client.live_tails(&app, later).await;
    assert_eq!(
        reads() - before_part_c,
        2 * per_look,
        "post-write observation must still run before hitting second guard"
    );
    assert!(client.delivery_loss_blocks_cursor());
    assert!(
        !live_coverage(&client).await.settled.is_empty(),
        "slices were settled before post-write loss arrived"
    );
    assert_eq!(
        tails_c.owed_until(&INBOX, &relay(), later),
        later,
        "post-write delivery_loss_blocks_cursor guard must withhold live tail"
    );
}

/// Regression: if a sibling connection appends an uncover that prunes an
/// earlier receipt release on `route_a` between `pruned_through` and the
/// uncover-log scan during `live_tails`, `LiveCoverage`'s released-receipt
/// cache must NOT miss `route_a` or suppress recovery of its released second
/// (`mdk#4625`).
// Needs one thread: the hook that commits mid-read is thread-local to the reads it interrupts.
#[tokio::test]
async fn live_tails_preserves_released_boundary_when_sibling_prunes_uncover_log_mid_read() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::cell::RefCell;

    struct SiblingPrune {
        sibling_app: storage_sqlite::SqliteAppStorage,
        route_b: TransportReconciliationRoute,
        now: u64,
        fired: bool,
    }

    thread_local! {
        static LIVE_PRUNE_HOOK: RefCell<Option<SiblingPrune>> = const { RefCell::new(None) };
    }

    fn fire_sibling_prune(event: TraceEvent<'_>) {
        let TraceEvent::Stmt(_, sql) = event else {
            return;
        };
        if sql.contains(
            "SELECT DISTINCT route_kind, route_id FROM account_recovery_coverage_uncovers",
        ) && sql.contains("WHERE generation > ?1")
            && !sql.contains("until_seconds")
        {
            LIVE_PRUNE_HOOK.with(|slot| {
                let mut slot = slot.borrow_mut();
                if let Some(state) = slot.as_mut()
                    && !state.fired
                {
                    state.fired = true;
                    state
                        .sibling_app
                        .uncover_recovery_coverage(
                            std::slice::from_ref(&state.route_b),
                            state.now.saturating_sub(60),
                            storage_sqlite::CopyFloorReason::Loss,
                        )
                        .unwrap();
                }
            });
        }
    }

    let f = fixture().await;
    let app = f.storage.app_storage();
    let sibling_storage = crate::MarmotApp::with_relays_and_config(
        f._dir.path(),
        vec![RELAY.to_owned()],
        crate::MarmotAppConfig::white_noise(),
    )
    .account_storage("alice")
    .unwrap();
    let sibling_app = sibling_storage.app_storage();
    assert!(
        !sibling_app.shares_connection_with(&app),
        "regression must use a genuine second SQLite connection"
    );

    let all_routes = routes(&f.client);
    let route_a = all_routes
        .iter()
        .find(|r| matches!(r, TransportReconciliationRoute::Group(_)))
        .expect("fixture has a group route")
        .clone();
    let route_b = INBOX;
    let now = unix_now_seconds();

    // 1. Warm `LiveCoverage::released_cache` on `f.client` with no released
    //    receipts; `route_a`'s live tail covers through `now`.
    let initial_tails = f.client.live_tails(&app, now).await;
    assert!(
        initial_tails.owed_until(&route_a, &relay(), now) < now,
        "initial live tail must cover route_a through now before any release"
    );

    // 2. Through the client's own connection, release a receipt on `route_a` at
    //    `released_at` (generation 1) via `stage_recovery_slice` +
    //    `reclaim_staged_recovery_routes`, then fill the uncover log to its
    //    4,096-row bound with `route_b` uncovers inside one transaction. Any
    //    commit by the sibling before the observation would drop the whole
    //    cache, and the incremental scan this test interrupts would not run.
    let released_at = now;
    let transport_group_id = match route_a {
        TransportReconciliationRoute::Group(id) => id.to_vec(),
        TransportReconciliationRoute::Inbox => unreachable!("route_a is a group route"),
    };
    let staged_delivery = cgka_traits::TransportDelivery {
        account_id: cgka_traits::MemberId::new(vec![0xaa; 32]),
        group_id_hint: None,
        message: cgka_traits::transport::TransportMessage {
            id: cgka_traits::MessageId::new(vec![0x33; 32]),
            payload: vec![0x44; 32],
            timestamp: cgka_traits::transport::Timestamp(released_at),
            causal_deps: Vec::new(),
            source: cgka_traits::transport::TransportSource("nostr".to_owned()),
            envelope: cgka_traits::transport::TransportEnvelope::GroupMessage {
                transport_group_id,
            },
        },
        received_at: cgka_traits::transport::Timestamp(released_at),
        source: cgka_traits::TransportDeliverySource {
            transport: cgka_traits::transport::TransportSource("nostr".to_owned()),
            plane: cgka_traits::TransportDeliveryPlane::Group,
            endpoint: Some(cgka_traits::TransportEndpoint(relay())),
            subscription_id: Some("prune-interleave".to_owned()),
            wire: None,
        },
    };
    let stage_mark = app.recovery_coverage_mark().unwrap();
    app.stage_recovery_slice(
        &storage_sqlite::RecoveryStagedSlice {
            route: &route_a,
            relay: &relay(),
            events: &[staged_delivery],
            fetched_bytes: 0,
            covered: &[],
            proof: RecoveryCoverageProof::SweepSlice,
            mark: stage_mark,
        },
        now,
    )
    .unwrap();
    assert_eq!(
        app.reclaim_staged_recovery_routes(std::slice::from_ref(&route_a))
            .unwrap(),
        1
    );
    app.with_transaction(|| {
        for _ in 0..4095 {
            app.uncover_recovery_coverage(
                std::slice::from_ref(&route_b),
                now.saturating_sub(60),
                storage_sqlite::CopyFloorReason::Loss,
            )?;
        }
        Ok::<_, cgka_traits::storage::StorageError>(())
    })
    .unwrap();

    // 3. Arm the trace hook so the sibling prunes `route_a`'s generation-1
    //    uncover right before `f.client`'s uncover-log scan runs.
    LIVE_PRUNE_HOOK.with(|slot| {
        *slot.borrow_mut() = Some(SiblingPrune {
            sibling_app,
            route_b,
            now,
            fired: false,
        });
    });
    f.storage
        .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(fire_sibling_prune))
        .unwrap();

    let tails_after = f.client.live_tails(&app, now).await;

    f.storage
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    let fired = LIVE_PRUNE_HOOK.with(|slot| slot.borrow_mut().take().is_some_and(|s| s.fired));

    assert!(
        fired,
        "sibling prune hook must have fired between pruned_through and uncover scan"
    );
    assert_eq!(
        tails_after.owed_until(&route_a, &relay(), now),
        released_at,
        "live tail must start past route_a's released second and never suppress its recovery"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_clock_drives_adapter_live_boundary_and_tail_in_both_directions() {
    use std::sync::atomic::Ordering::SeqCst;

    let (_dir, relay_client, app) = scripted_app(
        vec![RELAY.into()],
        crate::MarmotAppConfig::white_noise(),
        None,
    );
    relay_client.vouch_sent_nothing.store(true, SeqCst);
    let clock = crate::ManualSessionClock::from_system_now();
    let behind = clock.wall_secs().saturating_sub(300);
    clock.set_wall_ms(behind * 1_000);
    let app = app.with_session_clock_for_test(clock.clone());

    let mut client = client_on_app_relay_plane(&app, "alice").await;
    relay_client.connect_relays(&[RELAY]).await;
    let storage = app.account_storage("alice").unwrap();
    let app_storage = storage.app_storage();

    // 1. Session clock behind system time: an empty admitted REQ must stamp
    //    `requested_at` / `live_from` at `behind`, never recording future
    //    `LiveBoundary` coverage past the frozen session clock.
    await_admission(&mut client, true)
        .await
        .expect("initial inbox source reaches admission");
    let tails_behind = client.live_tails(&app_storage, behind).await;
    assert_eq!(
        tails_behind.history_end(&INBOX, &relay()),
        Some(behind - 1),
        "live tail must start at the injected session clock when behind system time"
    );
    assert!(
        app_storage
            .recovery_coverage_covers(&INBOX, &[relay()], behind - 1, behind - 1)
            .unwrap(),
        "empty admitted REQ must cover through session_clock - 1"
    );
    assert!(
        !app_storage
            .recovery_coverage_covers(&INBOX, &[relay()], behind, behind)
            .unwrap(),
        "empty admitted REQ must not record future LiveBoundary coverage past session_clock"
    );

    // 2. Advance the session clock well past system time (+600s, i.e. +300s
    //    ahead of real wall clock) and issue a fresh activation: the adapter's
    //    new `requested_at` / `live_from` must follow the advanced clock so
    //    the full simulated offline interval `[behind, ahead - 1]` stays
    //    eligible for recovery rather than being capped at system time.
    clock.advance_secs(600);
    let ahead = clock.wall_secs();
    assert_eq!(ahead, behind + 600);

    super::scenario_tests::reactivate_client(&mut client).await;

    let tails_ahead = client.live_tails(&app_storage, ahead).await;
    assert_eq!(
        tails_ahead.history_end(&INBOX, &relay()),
        Some(ahead - 1),
        "reopened live tail must start at the advanced session clock, leaving the full offline gap eligible for recovery"
    );
    assert_eq!(
        tails_ahead.owed_until(&INBOX, &relay(), ahead),
        ahead - 1,
        "owed_until must reach ahead - 1 rather than being capped at real SystemTime"
    );
    assert!(
        app_storage
            .recovery_coverage_covers(&INBOX, &[relay()], ahead - 1, ahead - 1)
            .unwrap(),
        "reopened empty REQ must cover through ahead - 1"
    );
    assert!(
        !app_storage
            .recovery_coverage_covers(&INBOX, &[relay()], ahead, ahead)
            .unwrap(),
        "reopened empty REQ must not cover past ahead - 1"
    );
}
