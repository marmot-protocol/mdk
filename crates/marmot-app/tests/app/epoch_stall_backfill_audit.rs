//! Acceptance coverage for the epoch-stall backfill arm and escalation
//! decisions, through the forensic audit JSONL and the sync summary.
//!
//! PR #892 ships an epoch-gap backfill: once a group accumulates
//! `EPOCH_STALL_BACKFILL_THRESHOLD` distinct undecryptable messages at one
//! stalled epoch, the runtime arms a full-history transport replay to recover
//! the missed commit. The threshold is an empirical, single-cohort estimate the
//! detector's own docstring flags as provisional. To firm it up against more
//! cohorts a field export must reveal when and why a backfill fired — so the arm
//! decision emits one `epoch_stall_backfill_armed` forensic audit row, carrying
//! the stalled epoch and the threshold in force. These tests pin that row
//! through the account's forensic audit JSONL, the sanctioned channel for this
//! group-scoped evidence.
//!
//! Arming can also fail to work. A device that keeps arming and keeps trailing
//! the group is the 2026-07-29 field failure, where a device armed at three
//! successive stalled epochs and stayed hours behind with nothing surfaced. So
//! the third arm of an unrecovered run escalates: one `EpochStallEscalation` on
//! the sync summary (published to app subscribers as
//! `MarmotAppEvent::EpochStallEscalated`) plus one durable
//! `epoch_stall_backfill_escalated` row. The escalation tests below pin that
//! decision, its once-per-run latch, its reset when bob passes cleanly through
//! an epoch, and that the reset also lands when a convergence fold is what
//! carried him through — an epoch no delivery is ever read at, so only the
//! engine's own epoch passage can report it.
//!
//! The arm is driven through `AppClient::next_event` exactly as
//! `next_event_backfill.rs` does — the deterministic seam that avoids the full
//! runtime. Both tests share the same kind-445 probe and join path.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use crate::cursor_persistence::{AuditRowTracker, rows_of_kind};
use crate::limited_relay::{TestRelay, mock_relay};
use crate::next_event_backfill::{BACKFILL_THRESHOLD, join_bob, publish_burst};
use crate::{invite_bob, publish_bob_key_package, test_unix_now_seconds};
use marmot_account::AccountHome;
use marmot_app::{AuditLogSettings, CursorPersistence, MarmotApp, MarmotAppConfig};
use tokio::time::{sleep, timeout};
/// How long the arming `next_event` call is allowed to run before the test
/// gives up. With the arm it returns as soon as the threshold-crossing delivery
/// fires; the bound guards against a permanent hang.
const NEXT_EVENT_DEADLINE: Duration = Duration::from_secs(10);

/// Mirrors `marmot_app::client::history_recovery::epoch_stall::EPOCH_STALL_ESCALATION_ARM_THRESHOLD`
/// (crate-private, hence mirrored): backfills one group may arm in an
/// unrecovered run before the runtime escalates.
const ESCALATION_ARM_THRESHOLD: usize = 3;

/// Deadline for one of alice's commits to reach bob and advance his epoch.
const EPOCH_ADVANCE_DEADLINE: Duration = Duration::from_secs(20);

/// Poll interval while waiting for bob's epoch to advance.
///
/// The engine's settlement quiescence window ([`SETTLEMENT_QUIESCENCE_MS`])
/// is a genuine floor on how soon bob's open convergence pass can freeze and
/// fold alice's commit, so this wait cannot be removed — but it can be *waited
/// out* rather than slept through. The window's deadline is only pushed back when
/// the pass admits an input that could change its deterministic resolution
/// (`cgka_engine::distributed_convergence::admit_convergence_input`), and neither
/// re-draining nor re-driving convergence admits one once alice's single commit
/// is in, so polling this fast converges on the floor instead of on a multiple of
/// it.
const EPOCH_ADVANCE_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// The convergence settlement quiescence window this harness runs both of its
/// clients on, mirroring the protocol-pinned
/// `cgka_engine::canonicalization::V1_SETTLEMENT_QUIESCENCE_MS`.
///
/// Pinned explicitly rather than inherited, because the value a test-policy
/// build inherits is not the production one: `MarmotApp::with_relay_and_config`
/// defaults `dev_settlement_quiescence_ms` to `0` — instant settlement — under
/// the `test-policy-overrides` feature, which the workspace CI run enables
/// through `wn-cli`. That difference is not cosmetic here. At 1 s a convergence
/// pass stays open across a drain, so a device reads a burst of commits at the
/// epoch it was already sitting at and folds afterwards; at 0 ms every commit
/// folds inside its own ingest, so the runtime lands on an epoch per delivery and
/// no device can be carried *through* an epoch at all. The carry that
/// [`a_clean_recovery_reported_as_a_passage_ends_the_arm_run`] needs — an epoch
/// no landing report can cover — exists only in the first regime, which is also
/// the one real devices run in, so this file states the window it means instead
/// of taking whichever one the feature resolution hands it.
const SETTLEMENT_QUIESCENCE_MS: u64 = 1_000;

fn open_store(dir: &tempfile::TempDir, relay_url: &str) -> MarmotApp {
    open_store_with_config(dir, relay_url, MarmotAppConfig::white_noise())
}

fn open_store_with_config(
    dir: &tempfile::TempDir,
    relay_url: &str,
    config: MarmotAppConfig,
) -> MarmotApp {
    // Keep encrypted files and reopens without paying production allocator/fsync costs.
    storage_sqlite::relax_storage_for_test_process();
    MarmotApp::with_relay_and_config(
        dir.path(),
        relay_url.to_owned(),
        config
            .with_allow_loopback_relay_endpoints(true)
            .with_dev_settlement_quiescence_ms(SETTLEMENT_QUIESCENCE_MS),
    )
}

/// Envelope time for probes that must count as stall evidence: bob joined
/// moments ago, and traffic stamped within the clock-skew margin after his
/// Welcome may be the group's pre-Welcome history, which is not evidence
/// (`Group::transport_message_predates_local_copy`, mdk#3536).
fn stall_probe_created_at() -> u64 {
    test_unix_now_seconds() + cgka_traits::group::PRE_WELCOME_CLOCK_SKEW_SECS
}

/// Sum the `deliveries` counter across every `sync_drain` row: positive
/// evidence that a drain window actually ingested traffic. The absence tests
/// assert this against their probe count first, so a too-short drain window
/// fails loudly instead of letting the no-armed-row assertion pass vacuously.
fn total_sync_drain_deliveries(rows: &[serde_json::Value]) -> u64 {
    rows_of_kind(rows, "sync_drain")
        .iter()
        .filter_map(|row| row["kind"]["deliveries"].as_u64())
        .sum()
}

/// The domain-separated engine message refs reported at ingest.
///
/// This is the per-delivery evidence `sync_drain`'s aggregate count cannot
/// give: a test that has published a specific message can wait for *that*
/// delivery to have reached the engine rather than for some delivery to have.
/// The source message ids are hashed in the same v5 domain as the publishing
/// client's ids before correlation; raw transport ids never enter v5 JSONL.
fn ingested_message_ids(rows: &[serde_json::Value]) -> Vec<String> {
    rows_of_kind(rows, "ingest_outcome")
        .iter()
        .filter_map(|row| row["kind"]["message_ref"].as_str().map(ToOwned::to_owned))
        .collect()
}

/// A live group with bob (the stalled account under test) and alice, each in
/// their own store, plus the handles the tests drive them through.
struct StalledGroup {
    /// Kept bound so the mock relay outlives the clients.
    _relay: TestRelay,
    app_bob: MarmotApp,
    bob: marmot_app::AppClient,
    /// Alice advances the group epoch so bob can stall again at a new one.
    alice: marmot_app::AppClient,
    relay_url: String,
    group_id: cgka_traits::GroupId,
    /// Bob's transport route for the group, so tests can spray undecryptable
    /// traffic at it.
    nostr_group_id_hex: String,
}

/// Set up bob (the stalled account under test, own store) joined to a group
/// alice created (separate store), with forensic audit recording enabled.
async fn stalled_bob_in_a_live_group(
    dir_bob: &tempfile::TempDir,
    dir_alice: &tempfile::TempDir,
) -> StalledGroup {
    stalled_bob_in_a_live_group_with_config(dir_bob, dir_alice, MarmotAppConfig::white_noise())
        .await
}

async fn stalled_bob_in_a_live_group_with_config(
    dir_bob: &tempfile::TempDir,
    dir_alice: &tempfile::TempDir,
    bob_config: MarmotAppConfig,
) -> StalledGroup {
    let (relay, url) = mock_relay().await;

    // --- bob: the stalled account whose arm decision we pin (own store) ---
    let home_bob = AccountHome::open(dir_bob.path());
    home_bob.create_account("bob").unwrap();
    let bob_id = home_bob.account("bob").unwrap().account_id_hex;
    let app_bob = open_store_with_config(dir_bob, &url, bob_config);
    // Enable forensic audit recording before any client opens; the setting
    // persists in the store so every client this account builds records.
    app_bob
        .set_audit_log_settings(AuditLogSettings { enabled: true })
        .unwrap();
    publish_bob_key_package(&app_bob).await;

    // --- alice: separate store, creates the group so bob has a live group
    // subscription to receive undecryptable traffic on, and commits to it when a
    // test needs bob's epoch to advance ---
    let home_alice = AccountHome::open(dir_alice.path());
    home_alice.create_account("alice").unwrap();
    let app_alice = open_store(dir_alice, &url);
    let mut alice = app_alice.client("alice").await.unwrap();
    let group_id = invite_bob(&mut alice, "epoch-stall backfill audit", &bob_id).await;
    let (bob, nostr_group_id_hex) = join_bob(&app_bob, &group_id).await;

    StalledGroup {
        _relay: relay,
        app_bob,
        bob,
        alice,
        relay_url: url,
        group_id,
        nostr_group_id_hex,
    }
}

impl StalledGroup {
    async fn burst(&self, created_at: u64, prefix: &str, count: usize) {
        publish_burst(
            &self.relay_url,
            &self.nostr_group_id_hex,
            created_at,
            &format!("backfill-audit-probe:{prefix}"),
            count,
        )
        .await;
    }

    async fn drain_until_armed(
        &mut self,
        audit: &mut AuditRowTracker,
    ) -> Result<Vec<serde_json::Value>, tokio::time::error::Elapsed> {
        let mut rows = Vec::new();
        timeout(NEXT_EVENT_DEADLINE, async {
            loop {
                self.bob.sync().await.expect("live admission succeeds");
                rows.extend(audit.new_rows(&self.app_bob, "bob"));
                if !rows_of_kind(&rows, "epoch_stall_backfill_armed").is_empty() {
                    break;
                }
            }
        })
        .await?;
        Ok(rows)
    }

    #[cfg(marmot_app_feature = "test-policy-overrides")]
    async fn prepare_failing_run(&mut self, advance: &str, probes: &str) -> u64 {
        for run in 0..(ESCALATION_ARM_THRESHOLD - 1) {
            assert!(self.stall_bob_for_one_run(run).await.is_empty());
            self.advance_bobs_epoch(&format!("{advance}-{run}")).await;
        }
        let stalled_epoch = self.bobs_epoch();
        self.burst(stall_probe_created_at(), probes, BACKFILL_THRESHOLD + 1)
            .await;
        stalled_epoch
    }

    #[cfg(marmot_app_feature = "test-policy-overrides")]
    fn assert_escalation(&self, reported: &[marmot_app::EpochStallEscalation], stalled_epoch: u64) {
        assert_eq!(reported.len(), 1);
        let escalation = &reported[0];
        assert_eq!(escalation.group_id, self.group_id);
        assert_eq!(escalation.stalled_epoch, stalled_epoch);
        assert_eq!(escalation.arms, ESCALATION_ARM_THRESHOLD as u32);
    }

    /// Spray `BACKFILL_THRESHOLD` distinct undecryptable messages at bob's group
    /// route and drain them, which arms one epoch-gap backfill at bob's current
    /// epoch. Returns every escalation the draining syncs reported; the callers
    /// assert the arm rows themselves, so a run that failed to arm cannot leave
    /// an absence assertion holding vacuously.
    async fn stall_bob_for_one_run(&mut self, run: usize) -> Vec<marmot_app::EpochStallEscalation> {
        self.burst(
            stall_probe_created_at(),
            &format!("run-{run}-probe"),
            BACKFILL_THRESHOLD,
        )
        .await;
        let mut escalations = Vec::new();
        for _ in 0..5 {
            escalations.extend(self.bob.sync().await.unwrap().epoch_stall_escalations);
            sleep(Duration::from_millis(50)).await;
        }
        escalations
    }

    /// Alice commits a group-profile change and bob applies it, so bob's epoch
    /// advances the way the field devices' epochs advanced: by folding a peer's
    /// commit, without ever reaching the group's live epoch on his own.
    ///
    /// Applying an inbound commit is a two-step in this crate: the delivery is
    /// retained by `sync`, and the convergence pass that folds it cannot freeze
    /// until its quiescence window closes. The account worker drives that second
    /// step; a direct client must call `retry_group_convergence` itself.
    ///
    /// Awaits bob's observable epoch rather than a fixed wait: each pass re-drains,
    /// re-drives convergence, and reads the epoch, so the loop returns as soon as
    /// the fold lands instead of one whole `EPOCH_ADVANCE_POLL_INTERVAL` late.
    async fn advance_bobs_epoch(&mut self, name: &str) {
        let before = self.bobs_epoch();
        self.alice
            .update_group_profile(&self.group_id, Some(name), None)
            .await
            .unwrap();
        let deadline = Instant::now() + EPOCH_ADVANCE_DEADLINE;
        loop {
            self.bob.sync().await.unwrap();
            self.bob
                .retry_group_convergence(&self.group_id)
                .await
                .unwrap();
            if self.bobs_epoch() > before {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "bob did not apply alice's commit within the deadline",
            );
            sleep(EPOCH_ADVANCE_POLL_INTERVAL).await;
        }
    }

    /// Carry bob *through* an epoch instead of stopping at it: alice commits
    /// twice, bob retains *both* commits before he folds either, and the folds
    /// then take him past the middle epoch without a single delivery ever being
    /// read while he is there. That isolates the epoch *passage* as the only
    /// report that can decide the run: a landing position always arrives at the
    /// epoch bob sits on, and he never sits on the middle one.
    ///
    /// Ingesting and folding are two phases here, not one loop, and the split is
    /// what makes the carry deterministic rather than a race. Both commits have
    /// to be read before either is folded. Neither half of that is left to
    /// timing: [`SETTLEMENT_QUIESCENCE_MS`] keeps the convergence pass open
    /// across the drain that reads them (bob retains the first commit as
    /// convergence input and cannot even peel the second from below its epoch),
    /// and the fold is driven explicitly, by `retry_group_convergence`, only
    /// once the ingest phase has both. Interleaving the two — drain, fold, drain
    /// — would instead let a slow relay hand bob the second commit after the
    /// first had already been folded: that delivery is then read at the middle
    /// epoch, a landing report ends the run all by itself, and a test about
    /// passages passes without one. The ingest phase therefore waits on the
    /// engine's own ingest outcomes for exactly alice's two commit ids — the
    /// group's undecryptable probe traffic shares its `group_ref`, so a count
    /// would not do — and the epoch assertion between the phases pins that
    /// nothing folded early.
    async fn carry_bob_through_an_epoch(&mut self, name: &str) {
        let before = self.bobs_epoch();
        let mut audit_rows = AuditRowTracker::new("real v5 recovery row");
        let _baseline = audit_rows.new_rows(&self.app_bob, "bob");
        let mut commits = Vec::new();
        for step in ["a", "b"] {
            commits.extend(
                self.alice
                    .update_group_profile(&self.group_id, Some(&format!("{name}-{step}")), None)
                    .await
                    .unwrap()
                    .message_ids,
            );
        }
        assert_eq!(
            commits.len(),
            2,
            "the carry needs exactly two published commits: {commits:?}",
        );
        let commits = commits
            .iter()
            .map(|id| {
                marmot_forensics::v5::EngineMessageRef::from_message_id(&hex::decode(id).unwrap())
                    .unwrap()
                    .as_str()
                    .to_owned()
            })
            .collect::<Vec<_>>();

        // Phase one: ingest both commits, fold neither.
        let deadline = Instant::now() + EPOCH_ADVANCE_DEADLINE;
        let mut ingested = HashSet::new();
        loop {
            self.bob.sync().await.unwrap();
            ingested.extend(ingested_message_ids(
                &audit_rows.new_rows(&self.app_bob, "bob"),
            ));
            if commits.iter().all(|commit| ingested.contains(commit)) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "bob did not ingest both of alice's commits within the deadline",
            );
            sleep(EPOCH_ADVANCE_POLL_INTERVAL).await;
        }
        assert_eq!(
            self.bobs_epoch(),
            before,
            "reading deliveries must not fold: both commits have to be read at the armed epoch",
        );

        // Phase two: fold, without reading anything else. Bob transits the
        // middle epoch with no delivery to read it at, which is exactly the
        // runtime behavior under test.
        let deadline = Instant::now() + EPOCH_ADVANCE_DEADLINE;
        loop {
            self.bob
                .retry_group_convergence(&self.group_id)
                .await
                .unwrap();
            if self.bobs_epoch() >= before + 2 {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "bob did not fold both of alice's commits within the deadline",
            );
            sleep(EPOCH_ADVANCE_POLL_INTERVAL).await;
        }
    }

    /// Bob's current group epoch.
    fn bobs_epoch(&self) -> u64 {
        self.bob.group_mls_state(&self.group_id).unwrap().epoch
    }
}

/// Arming a backfill records exactly one `epoch_stall_backfill_armed` row,
/// group-scoped and carrying the stalled epoch and the threshold in force.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn arming_a_backfill_records_one_epoch_stall_backfill_armed_row() {
    let dir_bob = tempfile::tempdir().unwrap();
    let dir_alice = tempfile::tempdir().unwrap();
    let mut live = stalled_bob_in_a_live_group(&dir_bob, &dir_alice).await;

    let stalled_epoch = live.bob.group_mls_state(&live.group_id).unwrap().epoch;

    // Arm the detector with exactly `BACKFILL_THRESHOLD` distinct undecryptable
    // messages at bob's live epoch. Present-dated so they clear any since floor
    // and reach bob's live subscription; distinct markers make distinct event
    // ids, hence distinct undecryptables at the one stalled epoch.
    live.burst(stall_probe_created_at(), "arm", BACKFILL_THRESHOLD)
        .await;

    let mut audit_rows = AuditRowTracker::new("real v5 recovery row");
    // Native admission can consume the whole burst in one bounded turn.
    let rows = live
        .drain_until_armed(&mut audit_rows)
        .await
        .expect("the burst arms recovery within the existing deadline");
    let armed = rows_of_kind(&rows, "epoch_stall_backfill_armed");
    assert_eq!(
        armed.len(),
        1,
        "arming a backfill must record exactly one epoch_stall_backfill_armed row: {rows:?}"
    );
    let row = armed[0];
    assert_eq!(
        row["kind"]["stalled_epoch"].as_u64(),
        Some(stalled_epoch),
        "the row must carry the epoch bob was stalled at: {row}"
    );
    assert_eq!(
        row["kind"]["threshold"].as_u64(),
        Some(BACKFILL_THRESHOLD as u64),
        "the row must carry the threshold in force: {row}"
    );
    assert_eq!(
        row["group_ref"].as_str(),
        Some(
            marmot_forensics::v5::GroupRef::from_group_id(live.group_id.as_slice())
                .unwrap()
                .as_str()
        ),
        "the row is group-scoped via group_ref, not a duplicated field: {row}"
    );
}

/// A device woken mostly by notifications ingests its group's undecryptable
/// traffic in `Frozen` wakes, which track no stalls. When the main app next
/// syncs, that traffic arrives as duplicates, so live detection never counts
/// it (mdk#2257). The next `Advance` open must rebuild the evidence from the
/// retained deferred rows and arm.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn undecryptable_traffic_ingested_only_while_frozen_arms_on_the_next_advance_open() {
    let dir_bob = tempfile::tempdir().unwrap();
    let dir_alice = tempfile::tempdir().unwrap();
    let StalledGroup {
        _relay,
        app_bob,
        bob,
        alice: _alice,
        relay_url,
        group_id,
        nostr_group_id_hex,
    } = stalled_bob_in_a_live_group(&dir_bob, &dir_alice).await;
    let stalled_epoch = bob.group_mls_state(&group_id).unwrap().epoch;
    let mut audit_rows = AuditRowTracker::new("real v5 recovery row");
    let _setup_rows = audit_rows.new_rows(&app_bob, "bob");
    drop(bob);
    drop(app_bob);

    // A notification wake: a Frozen client over the same store ingests the
    // whole burst and retains each object as a deferred row.
    let app_frozen = open_store_with_config(
        &dir_bob,
        &relay_url,
        MarmotAppConfig::white_noise().with_cursor_persistence(CursorPersistence::Frozen),
    );
    let mut frozen = app_frozen.client("bob").await.unwrap();
    publish_burst(
        &relay_url,
        &nostr_group_id_hex,
        stall_probe_created_at(),
        "backfill-audit-probe:frozen",
        BACKFILL_THRESHOLD,
    )
    .await;
    let mut frozen_rows = Vec::new();
    let collected = timeout(NEXT_EVENT_DEADLINE, async {
        loop {
            frozen.sync().await.expect("frozen admission succeeds");
            frozen_rows.extend(audit_rows.new_rows(&app_frozen, "bob"));
            if ingested_message_ids(&frozen_rows).len() >= BACKFILL_THRESHOLD {
                break;
            }
        }
    })
    .await;
    if collected.is_err() {
        frozen_rows.extend(audit_rows.new_rows(&app_frozen, "bob"));
        let retained = ingested_message_ids(&frozen_rows).len();
        let kept = dir_bob.keep();
        fs_private::write_private(
            &kept.join("frozen-deadline-audit.json"),
            &serde_json::to_vec_pretty(&frozen_rows).unwrap(),
        )
        .unwrap();
        drop(frozen);
        drop(app_frozen);
        panic!(
            "the Frozen wake retains the whole burst within the existing deadline: retained={retained}, evidence={}",
            kept.display()
        );
    }
    assert!(
        rows_of_kind(&frozen_rows, "epoch_stall_backfill_armed").is_empty(),
        "a Frozen wake tracks no stalls: {frozen_rows:?}"
    );
    assert_eq!(
        ingested_message_ids(&frozen_rows).len(),
        BACKFILL_THRESHOLD,
        "the Frozen wake ingested the whole burst"
    );
    drop(frozen);
    drop(app_frozen);

    // The main app opens in Advance mode and arms from the retained rows,
    // without any of that traffic being delivered again.
    let app_advance = open_store(&dir_bob, &relay_url);
    let _advance = app_advance.client("bob").await.unwrap();
    let rows = audit_rows.new_rows(&app_advance, "bob");
    let armed = rows_of_kind(&rows, "epoch_stall_backfill_armed");
    assert_eq!(
        armed.len(),
        1,
        "the Advance open arms from the deferred rows: {rows:?}"
    );
    assert_eq!(
        armed[0]["kind"]["stalled_epoch"].as_u64(),
        Some(stalled_epoch),
        "the arm carries the epoch bob was stalled at: {}",
        armed[0]
    );
}

/// Below-threshold undecryptable traffic never crosses the arm decision, so it
/// records no `epoch_stall_backfill_armed` row. Guards the
/// `observe_undecryptable == false` path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn below_threshold_undecryptable_traffic_records_no_backfill_armed_row() {
    let dir_bob = tempfile::tempdir().unwrap();
    let dir_alice = tempfile::tempdir().unwrap();
    let mut live = stalled_bob_in_a_live_group(&dir_bob, &dir_alice).await;

    // Consume the setup rows (join-phase drains) so the delivery evidence
    // below counts the probes alone, not the welcome traffic.
    let mut audit_rows = AuditRowTracker::new("real v5 recovery row");
    let _setup_rows = audit_rows.new_rows(&live.app_bob, "bob");

    // One below the threshold: enough to accumulate a stall run but never arm.
    live.burst(stall_probe_created_at(), "below", BACKFILL_THRESHOLD - 1)
        .await;

    // The probes arm nothing, so `next_event` would block — drain with `sync`,
    // which returns after each drain window. Several passes give the mock relay
    // ample time to deliver all of the pre-published probes.
    for _ in 0..5 {
        live.bob.sync().await.unwrap();
        sleep(Duration::from_millis(50)).await;
    }

    let rows = audit_rows.new_rows(&live.app_bob, "bob");
    // Positive delivery evidence first: the drains must have ingested every
    // probe, otherwise the absence assertion below would hold vacuously.
    assert!(
        total_sync_drain_deliveries(&rows) >= (BACKFILL_THRESHOLD - 1) as u64,
        "the drain windows must have delivered all {} below-threshold probes: {rows:?}",
        BACKFILL_THRESHOLD - 1
    );
    assert!(
        rows_of_kind(&rows, "epoch_stall_backfill_armed").is_empty(),
        "below-threshold traffic must not arm a backfill: {rows:?}"
    );
}

/// A second burst of distinct undecryptable traffic at the *same* stalled epoch
/// records no further row: the row inherits the detector's once-per-stalled-epoch
/// debounce, since the recorder is only reached when `observe_undecryptable`
/// returns `true`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_stall_burst_at_the_same_epoch_records_no_further_row() {
    let dir_bob = tempfile::tempdir().unwrap();
    let dir_alice = tempfile::tempdir().unwrap();
    let mut live = stalled_bob_in_a_live_group(&dir_bob, &dir_alice).await;

    let stalled_epoch = live.bob.group_mls_state(&live.group_id).unwrap().epoch;
    let mut audit_rows = AuditRowTracker::new("real v5 recovery row");

    // First burst arms the backfill (row 1).
    let created_at = stall_probe_created_at();
    live.burst(created_at, "arm", BACKFILL_THRESHOLD).await;
    let arm_rows = live
        .drain_until_armed(&mut audit_rows)
        .await
        .expect("the first burst arms recovery within the existing deadline");
    assert_eq!(
        rows_of_kind(&arm_rows, "epoch_stall_backfill_armed").len(),
        1,
        "the first burst must have armed and recorded exactly one row: {arm_rows:?}"
    );

    // A second burst of *distinct* undecryptables at the same stalled epoch: the
    // group never advanced (undecryptable traffic does not move the epoch), so
    // the detector's debounce holds and no further row may be recorded. These
    // arm nothing, so drain with `sync` rather than the blocking `next_event`.
    assert_eq!(
        live.bob.group_mls_state(&live.group_id).unwrap().epoch,
        stalled_epoch,
        "sanity: undecryptable traffic must not have advanced bob's epoch",
    );
    live.burst(created_at, "again", BACKFILL_THRESHOLD).await;
    for _ in 0..5 {
        live.bob.sync().await.unwrap();
        sleep(Duration::from_millis(50)).await;
    }

    let post_arm_rows = audit_rows.new_rows(&live.app_bob, "bob");
    // Positive delivery evidence first: the post-arm drains must have ingested
    // the whole second burst, otherwise the debounce assertion below would
    // hold vacuously.
    assert!(
        total_sync_drain_deliveries(&post_arm_rows) >= BACKFILL_THRESHOLD as u64,
        "the drain windows must have delivered all {BACKFILL_THRESHOLD} second-burst probes: \
         {post_arm_rows:?}"
    );
    assert!(
        rows_of_kind(&post_arm_rows, "epoch_stall_backfill_armed").is_empty(),
        "a second burst at the same stalled epoch must not record a further row: {post_arm_rows:?}"
    );
}

/// Arming the backfill again and again without ever catching up reports the
/// group exactly once: `ESCALATION_ARM_THRESHOLD` arms in one unrecovered run
/// produce one `EpochStallEscalation` on the sync summary and one
/// `epoch_stall_backfill_escalated` row, while the arms below the threshold
/// report nothing. This is the field failure the escalation exists for — a
/// device that armed at three successive stalled epochs and stayed hours behind
/// with nothing surfaced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_arming_without_recovery_escalates_exactly_once() {
    let dir_bob = tempfile::tempdir().unwrap();
    let dir_alice = tempfile::tempdir().unwrap();
    let mut live = stalled_bob_in_a_live_group(&dir_bob, &dir_alice).await;
    let mut audit_rows = AuditRowTracker::new("real v5 recovery row");
    let _setup_rows = audit_rows.new_rows(&live.app_bob, "bob");

    let mut escalations = Vec::new();
    let mut stalled_epochs = Vec::new();
    for run in 0..ESCALATION_ARM_THRESHOLD {
        stalled_epochs.push(live.bobs_epoch());
        let reported = live.stall_bob_for_one_run(run).await;
        if run + 1 < ESCALATION_ARM_THRESHOLD {
            assert!(
                reported.is_empty(),
                "arm {} of {ESCALATION_ARM_THRESHOLD} must not escalate yet: {reported:?}",
                run + 1
            );
            // The device recovers part of the backlog and moves an epoch — the
            // shape that made the field failure invisible — but it is still
            // behind, so the next stall continues the same run.
            live.advance_bobs_epoch(&format!("advanced-{run}")).await;
        }
        escalations.extend(reported);
    }

    assert_eq!(
        escalations.len(),
        1,
        "an unrecovered run must escalate exactly once: {escalations:?}"
    );
    let escalation = &escalations[0];
    assert_eq!(escalation.group_id, live.group_id);
    assert_eq!(
        escalation.arms, ESCALATION_ARM_THRESHOLD as u32,
        "the escalation must carry the arms it took to decide: {escalation:?}"
    );
    assert_eq!(
        escalation.stalled_epoch,
        *stalled_epochs.last().unwrap(),
        "the escalation must carry the epoch bob was stalled at: {escalation:?}"
    );

    let rows = audit_rows.new_rows(&live.app_bob, "bob");
    assert_eq!(
        rows_of_kind(&rows, "epoch_stall_backfill_armed").len(),
        ESCALATION_ARM_THRESHOLD,
        "each stalled epoch must still record its own arm row: {rows:?}"
    );
    let escalated = rows_of_kind(&rows, "epoch_stall_backfill_escalated");
    assert_eq!(
        escalated.len(),
        1,
        "the escalation must be durable in the forensic record exactly once: {rows:?}"
    );
    let row = escalated[0];
    assert_eq!(
        row["kind"]["stalled_epoch"].as_u64(),
        Some(*stalled_epochs.last().unwrap()),
        "the row must carry the epoch bob was stalled at: {row}"
    );
    assert_eq!(
        row["kind"]["arms"].as_u64(),
        Some(ESCALATION_ARM_THRESHOLD as u64),
        "the row must carry the arms in the run: {row}"
    );
    assert_eq!(
        row["kind"]["arm_threshold"].as_u64(),
        Some(ESCALATION_ARM_THRESHOLD as u64),
        "the row must carry the threshold in force: {row}"
    );
    assert_eq!(
        row["group_ref"].as_str(),
        Some(
            marmot_forensics::v5::GroupRef::from_group_id(live.group_id.as_slice())
                .unwrap()
                .as_str()
        ),
        "the row is group-scoped via group_ref, not a duplicated field: {row}"
    );
}

/// A device that recovers cleanly is not escalated, because the convergence fold
/// that carried it reports the epochs it passed through.
///
/// Bob arms, then one real fold takes him past an epoch he never stalled at. No
/// delivery is ever read while he is there — the epoch a delivery is read at is
/// a landing position, and he never lands on that one — so the only report that
/// can end his unrecovered run is the engine's `EpochChanged` passage. The
/// runtime feeds it to the detector, the run ends, and his next two stalls are a
/// fresh run's first and second arms rather than the old run's second and third.
///
/// This is the runtime half of the passage report, and the half the detector unit
/// tests cannot pin: they hand the detector a passage directly, so they keep
/// passing whether or not a real fold produces one. The rule the passage feeds is
/// `GroupStall::observe_epoch`; the arithmetic that turns one passage into two
/// reports is pinned by
/// `a_spanning_passage_off_the_armed_epoch_ends_the_arm_run`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_clean_recovery_reported_as_a_passage_ends_the_arm_run() {
    let dir_bob = tempfile::tempdir().unwrap();
    let dir_alice = tempfile::tempdir().unwrap();
    let mut live = stalled_bob_in_a_live_group(&dir_bob, &dir_alice).await;
    let mut audit_rows = AuditRowTracker::new("real v5 recovery row");
    let _setup_rows = audit_rows.new_rows(&live.app_bob, "bob");

    // Arm one: bob stalls at the epoch he starts on.
    assert!(
        live.stall_bob_for_one_run(0).await.is_empty(),
        "the first arm of a run must not escalate",
    );

    // He then recovers cleanly through an epoch — the one thing that ends the
    // run — carried by a fold that reports its passage and nothing else.
    let armed_epoch = live.bobs_epoch();
    live.carry_bob_through_an_epoch("recovered").await;
    assert!(
        live.bobs_epoch() >= armed_epoch + 2,
        "the carry must take bob past an epoch, not stop at the next one",
    );

    // The two stalls that follow are unrelated to the armed run, and the detector
    // now knows it: they open a new run instead of completing the old one.
    assert!(
        live.stall_bob_for_one_run(1).await.is_empty(),
        "a stall after a clean recovery must not escalate on its own",
    );
    live.advance_bobs_epoch("advanced").await;
    let escalations = live.stall_bob_for_one_run(2).await;

    assert!(
        escalations.is_empty(),
        "a recovery the runtime reported must not be counted as an arm: {escalations:?}",
    );
    // Three arms did happen — the absence above is a decision, not a run that
    // never armed — and none of them was reported.
    let rows = audit_rows.new_rows(&live.app_bob, "bob");
    assert_eq!(
        rows_of_kind(&rows, "epoch_stall_backfill_armed").len(),
        ESCALATION_ARM_THRESHOLD,
        "each stalled epoch must still record its own arm row: {rows:?}"
    );
    assert!(
        rows_of_kind(&rows, "epoch_stall_backfill_escalated").is_empty(),
        "no escalation row may be recorded: {rows:?}"
    );
}

/// A later delivery failure must not strand an escalation produced by the
/// completed delivery immediately before it. The escalation belongs to N's
/// persisted boundary and therefore travels in the error's completed prefix
/// when N+1 fails before ingest.
#[cfg(marmot_app_feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn escalation_from_completed_delivery_survives_later_sync_failure() {
    let dir_bob = tempfile::tempdir().unwrap();
    let dir_alice = tempfile::tempdir().unwrap();
    let config = MarmotAppConfig::white_noise()
        .with_dev_fail_sync_before_delivery(BACKFILL_THRESHOLD as u64);
    let mut live = stalled_bob_in_a_live_group_with_config(&dir_bob, &dir_alice, config).await;

    // Two prior arms establish one unrecovered run. Each burst has exactly the
    // configured number of deliveries, so no N+1 exists to trigger the fault.
    let stalled_epoch = live
        .prepare_failing_run("advanced", "failing-run-probe")
        .await;

    let failure = live
        .bob
        .sync_with_partial_progress()
        .await
        .expect_err("delivery after the threshold-crossing escalation must fail");
    assert!(
        failure
            .source
            .to_string()
            .contains("injected catch-up delivery failure")
    );
    live.assert_escalation(
        &failure.partial_summary.epoch_stall_escalations,
        stalled_epoch,
    );
}

#[cfg(marmot_app_feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compatibility_sync_retains_escalation_after_failure() {
    let dir_bob = tempfile::tempdir().unwrap();
    let dir_alice = tempfile::tempdir().unwrap();
    let config = MarmotAppConfig::white_noise()
        .with_dev_fail_sync_before_delivery(BACKFILL_THRESHOLD as u64);
    let mut live = stalled_bob_in_a_live_group_with_config(&dir_bob, &dir_alice, config).await;

    let stalled_epoch = live
        .prepare_failing_run("compatibility-advanced", "compatibility-failing-run-probe")
        .await;

    let error = live
        .bob
        .sync()
        .await
        .expect_err("the delivery after the threshold-crossing escalation must fail");
    assert!(
        error
            .to_string()
            .contains("injected catch-up delivery failure")
    );

    let recovered = live
        .bob
        .sync()
        .await
        .expect("the retained client must surface the stashed escalation");
    live.assert_escalation(&recovered.epoch_stall_escalations, stalled_epoch);
    assert!(
        live.bob
            .sync()
            .await
            .unwrap()
            .epoch_stall_escalations
            .is_empty(),
        "the retained escalation must be reported exactly once",
    );
}

/// A failed app-projection checkpoint excludes that batch's message/join
/// outputs, but it must not discard the one-shot escalation raised by a durable
/// engine outcome in the same batch.
#[cfg(marmot_app_feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn escalation_survives_failed_projection_checkpoint() {
    let dir_bob = tempfile::tempdir().unwrap();
    let dir_alice = tempfile::tempdir().unwrap();
    let config = MarmotAppConfig::white_noise()
        .with_dev_fail_sync_before_boundary_save(BACKFILL_THRESHOLD as u64);
    let mut live = stalled_bob_in_a_live_group_with_config(&dir_bob, &dir_alice, config).await;

    let stalled_epoch = live
        .prepare_failing_run("checkpoint-advanced", "checkpoint-failing-probe")
        .await;

    let failure = live
        .bob
        .sync_with_partial_progress()
        .await
        .expect_err("the accumulated projection checkpoint must fail");
    assert!(
        failure
            .source
            .to_string()
            .contains("injected catch-up boundary save failure")
    );
    assert!(failure.partial_summary.messages.is_empty());
    assert!(failure.partial_summary.joined_groups.is_empty());
    live.assert_escalation(
        &failure.partial_summary.epoch_stall_escalations,
        stalled_epoch,
    );
}

/// An epoch bob passes through cleanly — he keeps up with alice's commits
/// without stalling at that epoch — ends the arm run. Later arms then open a new
/// run, so `ESCALATION_ARM_THRESHOLD` arms spread across a recovery never
/// escalate: escalation reports a device that cannot catch up, not one that
/// needed repair more than once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_epoch_passed_cleanly_between_arms_never_escalates() {
    let dir_bob = tempfile::tempdir().unwrap();
    let dir_alice = tempfile::tempdir().unwrap();
    let mut live = stalled_bob_in_a_live_group(&dir_bob, &dir_alice).await;
    let mut audit_rows = AuditRowTracker::new("real v5 recovery row");
    let _setup_rows = audit_rows.new_rows(&live.app_bob, "bob");

    let mut escalations = live.stall_bob_for_one_run(0).await;
    // Bob now keeps up with two of alice's commits without stalling in between,
    // so he left an epoch cleanly: whatever the first arm was about is over.
    live.advance_bobs_epoch("kept-up-1").await;
    live.advance_bobs_epoch("kept-up-2").await;

    // Two further arms — three in total, the escalation threshold — but the run
    // restarted, so none of them escalates.
    for run in 1..ESCALATION_ARM_THRESHOLD {
        escalations.extend(live.stall_bob_for_one_run(run).await);
        live.advance_bobs_epoch(&format!("behind-again-{run}"))
            .await;
    }

    assert!(
        escalations.is_empty(),
        "arms split by a clean epoch must not escalate: {escalations:?}"
    );
    let rows = audit_rows.new_rows(&live.app_bob, "bob");
    assert_eq!(
        rows_of_kind(&rows, "epoch_stall_backfill_armed").len(),
        ESCALATION_ARM_THRESHOLD,
        "all three arms must have happened, so the absence above is not vacuous: {rows:?}"
    );
    assert!(
        rows_of_kind(&rows, "epoch_stall_backfill_escalated").is_empty(),
        "no escalation row may be recorded: {rows:?}"
    );
}
