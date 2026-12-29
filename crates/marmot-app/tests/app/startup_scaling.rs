//! Startup scaling benchmarks for the account-open critical path (mdk#1161).
//!
//! Each case builds an on-disk store with N groups, M invited members per
//! group, and P application messages per group. It records the resulting
//! SQLCipher database footprint, tears everything down, then measures a cold
//! reopen the way a host app boots:
//!
//! 1. `MarmotApp::chat_list` on a fresh app instance, **before** any runtime
//!    exists — the persisted chat-projection read a host renders first.
//! 2. `MarmotAppRuntime::start()` (the readiness acknowledgement wait), then
//!    a completed `group_members` read — the group-read readiness boundary
//!    hosts experience. The read answers from the published read state,
//!    asking the worker to hydrate the group first if startup has not yet
//!    (mdk#3273), and the pending Welcome query after it is what proves the
//!    worker has finished startup.
//!
//! The measurements are reported separately because the issue's acceptance
//! criterion is that (1) stays flat while (2) is allowed to scale until the
//! hydration work is bounded. Stage attribution (session open, group
//! hydration) comes from the `AppPerformanceTelemetry` stage metrics added
//! alongside this benchmark, sampled only after the pending Welcome query
//! completes so every startup stage sample is present regardless of
//! executor scheduling.
//!
//! Results are printed as stable `MDK_BENCH ...` lines so CI can grep and
//! archive them; there are no timing assertions (except the smoke case's
//! sanity checks) because shared runners make wall-clock bounds flaky. Run
//! the full matrix with `just bench-startup`; only the small smoke case runs
//! in the normal test suite.
//!
//! # Harness shape
//!
//! Member key-package donors live in their own store: `MarmotAppRuntime`
//! reconciles every local-signing account in a store, so donor accounts in the
//! bench store would multiply the measured worker count. Donors publish one
//! cached key package each to the mock relay and are referenced by account id
//! when the bench account creates groups.

use std::path::Path;
use std::time::{Duration, Instant};

use marmot_account::AccountHome;
use marmot_app::{MarmotApp, MarmotAppConfig, MarmotAppRuntime};
use nostr_sdk::local_relay::{LocalRelay, RateLimit};

const BENCH_ACCOUNT: &str = "bench";

/// A relay without the SDK's per-minute limits. Its default of 60 events a
/// minute refuses most of a large fixture's Welcomes and messages.
pub(crate) async fn unlimited_relay() -> LocalRelay {
    let relay = crate::limited_relay::app_relay_builder()
        .rate_limit(RateLimit {
            notes_per_minute: u32::MAX,
            ..RateLimit::default()
        })
        .queries_per_minute(u32::MAX)
        .messages_per_minute(u32::MAX)
        .build();
    relay.run().await.unwrap();
    relay
}

fn open_store(dir: &tempfile::TempDir, relay_url: &str) -> MarmotApp {
    MarmotApp::with_relay_and_config(
        dir.path(),
        relay_url.to_owned(),
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    )
}

struct BenchReport {
    groups: usize,
    roster: usize,
    messages_per_group: usize,
    /// Main SQLCipher database file after fixture connections close.
    database_bytes: u64,
    /// Main database plus any SQLite WAL and shared-memory sidecars.
    database_footprint_bytes: u64,
    /// Cold `MarmotApp::chat_list` read on a fresh app, before any runtime.
    chat_list: Duration,
    /// `MarmotAppRuntime::start()` wall clock on the same cold store.
    start_ready: Duration,
    /// First `group_members` read after `start()`: it answers from the
    /// published read state, waiting for the worker only while startup has
    /// not hydrated the group. Zero for the zero-group case.
    group_read: Duration,
    /// Time from the group read through the worker drain and Welcome query.
    pending_welcome_query: Duration,
    /// Stage sums from the runtime's `AppPerformanceSnapshot` (one account,
    /// so each stage holds exactly one startup sample).
    account_open_wait_ms: u64,
    session_open_ms: u64,
    group_hydration_ms: u64,
}

impl BenchReport {
    fn print(&self, case: &str) {
        println!(
            "MDK_BENCH startup_scaling case={case} groups={} roster={} messages_per_group={} \
             database_bytes={} database_footprint_bytes={} chat_list_ms={} ready_ms={} \
             group_read_ms={} pending_welcome_query_ms={} account_open_wait_ms={} \
             session_open_ms={} group_hydration_ms={}",
            self.groups,
            self.roster,
            self.messages_per_group,
            self.database_bytes,
            self.database_footprint_bytes,
            self.chat_list.as_millis(),
            self.start_ready.as_millis(),
            self.group_read.as_millis(),
            self.pending_welcome_query.as_millis(),
            self.account_open_wait_ms,
            self.session_open_ms,
            self.group_hydration_ms,
        );
    }
}

fn file_bytes(path: &Path) -> u64 {
    std::fs::metadata(path).map_or(0, |metadata| metadata.len())
}

fn database_footprint(path: &Path) -> (u64, u64) {
    let database_bytes = file_bytes(path);
    let mut wal_path = path.as_os_str().to_owned();
    wal_path.push("-wal");
    let mut shm_path = path.as_os_str().to_owned();
    shm_path.push("-shm");
    let footprint =
        database_bytes + file_bytes(Path::new(&wal_path)) + file_bytes(Path::new(&shm_path));
    (database_bytes, footprint)
}

/// Build the fixture store, then cold-reopen it and measure. See module docs.
async fn run_case(groups: usize, roster: usize, messages_per_group: usize) -> BenchReport {
    let relay = unlimited_relay().await;
    let url = relay.url().await.to_string();

    // --- donor store: `roster` member accounts, one published key package each ---
    let dir_donors = tempfile::tempdir().unwrap();
    let home_donors = AccountHome::open(dir_donors.path());
    let app_donors = open_store(&dir_donors, &url);
    let mut member_ids = Vec::with_capacity(roster);
    for member in 0..roster {
        let label = format!("m{member}");
        home_donors.create_account(&label).unwrap();
        member_ids.push(home_donors.account(&label).unwrap().account_id_hex);
        let mut donor = app_donors.client(&label).await.unwrap();
        donor.publish_key_package().await.unwrap();
    }

    // --- bench store: one account, N groups over the donor roster ---
    let dir_bench = tempfile::tempdir().unwrap();
    let home_bench = AccountHome::open(dir_bench.path());
    home_bench.create_account(BENCH_ACCOUNT).unwrap();
    let mut group_ids = Vec::with_capacity(groups);
    {
        let app_fixture = open_store(&dir_bench, &url);
        let mut client = app_fixture.client(BENCH_ACCOUNT).await.unwrap();
        let member_refs: Vec<&str> = member_ids.iter().map(String::as_str).collect();
        for group in 0..groups {
            let group_id = client
                .create_group(&format!("bench group {group}"), &member_refs)
                .await
                .unwrap()
                .operation
                .expect("eligible fixture members");
            for message in 0..messages_per_group {
                client
                    .send(
                        &group_id,
                        format!("bench group {group} message {message}").as_bytes(),
                    )
                    .await
                    .unwrap();
            }
            group_ids.push(group_id);
        }
    }
    let database_path = home_bench.account_dir(BENCH_ACCOUNT).join("session.sqlite");
    let (database_bytes, database_footprint_bytes) = database_footprint(&database_path);
    assert!(
        database_bytes > 0,
        "fixture database must exist and be non-empty"
    );

    // --- cold reopen: durable chat projection first, then full readiness ---
    let app = open_store(&dir_bench, &url);
    let chat_list_started = Instant::now();
    let rows = app.chat_list(BENCH_ACCOUNT, false).unwrap();
    let chat_list = chat_list_started.elapsed();
    assert_eq!(rows.len(), groups, "cold chat list must hold every group");

    let runtime = MarmotAppRuntime::new(app);
    let start_started = Instant::now();
    runtime.start().await.unwrap();
    let start_ready = start_started.elapsed();

    // Group-read readiness is a completed `group_members` read, not the
    // `start()` return: the read answers from the published read state, and
    // while startup has not hydrated the group it waits for the worker to.
    // Timing it probes the boundary hosts actually experience.
    let group_read = match group_ids.last() {
        Some(group_id) => {
            let read_started = Instant::now();
            let members = runtime
                .group_members(BENCH_ACCOUNT, group_id)
                .await
                .unwrap();
            assert_eq!(members.len(), roster + 1, "roster plus the creator");
            read_started.elapsed()
        }
        None => Duration::ZERO,
    };

    let pending_started = Instant::now();
    // The worker defers the drain through startup. Include that wait in
    // the measurement, outside the Welcome read's two-minute reply budget:
    // hydrating thousands of groups can take longer than the read allows.
    runtime.drain_in_flight_work().await.unwrap();
    let pending = runtime
        .pending_welcome_deliveries(BENCH_ACCOUNT)
        .await
        .unwrap();
    let pending_welcome_query = pending_started.elapsed();
    assert!(pending.is_empty(), "all fixture Welcomes were acknowledged");
    // Every startup phase defers that query until startup ends, so sampling
    // telemetry after it finds every post-open stage sample.

    let snapshot = runtime
        .shared_services()
        .app_performance_telemetry()
        .snapshot();
    let report = BenchReport {
        groups,
        roster,
        messages_per_group,
        database_bytes,
        database_footprint_bytes,
        chat_list,
        start_ready,
        group_read,
        pending_welcome_query,
        account_open_wait_ms: snapshot.account_open.duration_ms.sum_ms,
        session_open_ms: snapshot.account_session_open.duration_ms.sum_ms,
        group_hydration_ms: snapshot.account_group_hydration.duration_ms.sum_ms,
    };
    runtime.shutdown().await;
    report
}

/// Bench bodies compose many app boots and MLS commits on the multi-thread
/// flavor every production binding uses; debug builds need more than libtest's
/// default 2 MiB stack on every thread (same shape as `cursor_persistence.rs`).
fn run_bench(name: &'static str, groups: usize, roster: usize, messages_per_group: usize) {
    let thread = std::thread::Builder::new()
        .name(name.to_owned())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let test_runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_stack_size(8 * 1024 * 1024)
                .enable_all()
                .build()
                .unwrap();
            let report = test_runtime.block_on(run_case(groups, roster, messages_per_group));
            report.print(name);
        })
        .unwrap();
    thread.join().unwrap();
}

/// Small un-ignored smoke case: keeps the harness itself compiling and
/// working in every CI run without the full matrix's cost.
#[test]
fn startup_scaling_smoke() {
    run_bench("smoke", 3, 1, 0);
}

#[test]
#[ignore = "startup scaling benchmark; run via `just bench-startup`"]
fn startup_scaling_groups_0() {
    run_bench("groups_0", 0, 0, 0);
}

#[test]
#[ignore = "startup scaling benchmark; run via `just bench-startup`"]
fn startup_scaling_groups_10() {
    run_bench("groups_10", 10, 1, 0);
}

#[test]
#[ignore = "startup scaling benchmark; run via `just bench-startup`"]
fn startup_scaling_groups_100() {
    run_bench("groups_100", 100, 1, 0);
}

#[test]
#[ignore = "startup scaling benchmark; run via `just bench-startup`"]
fn startup_scaling_groups_1000() {
    run_bench("groups_1000", 1000, 1, 0);
}

#[test]
#[ignore = "startup scaling benchmark; run via `just bench-startup`"]
fn startup_scaling_groups_3000() {
    run_bench("groups_3000", 3000, 1, 0);
}

#[test]
#[ignore = "startup scaling benchmark; run via `just bench-startup`"]
fn startup_scaling_roster_8() {
    run_bench("roster_8", 10, 8, 0);
}

#[test]
#[ignore = "startup scaling benchmark; run via `just bench-startup`"]
fn startup_scaling_roster_64() {
    run_bench("roster_64", 10, 64, 0);
}

#[test]
#[ignore = "startup scaling benchmark; run via `just bench-startup`"]
fn startup_scaling_messages_32() {
    run_bench("messages_32", 10, 1, 32);
}

#[test]
#[ignore = "retained-history startup measurement; no timing threshold"]
fn startup_retained_history() {
    let messages = std::env::var("MDK_STARTUP_HISTORY_MESSAGES")
        .map(|value| {
            value
                .parse()
                .expect("MDK_STARTUP_HISTORY_MESSAGES must be a count")
        })
        .unwrap_or(10_000);
    run_bench("retained_history", 1, 1, messages);
}

/// The smoke fixtures alone stay below the SDK's 60-event burst limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scaling_relay_acknowledges_a_hundred_events_on_one_connection() {
    use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind};
    use nostr_sdk::relay::Relay;

    let relay = unlimited_relay().await;
    let publisher = Relay::new(relay.url().await);
    publisher.try_connect().await.unwrap();
    let keys = Keys::generate();
    for index in 0..100 {
        let event = EventBuilder::new(Kind::TextNote, index.to_string())
            .finalize(&keys)
            .unwrap();
        let receipt = publisher.send_event(&event).await.unwrap();
        assert!(receipt.status().is_ack());
    }
    publisher.shutdown();
}
