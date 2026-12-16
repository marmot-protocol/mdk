use super::tests::age;
use super::*;
struct HealthFixture {
    root: tempfile::TempDir,
    app: MarmotApp,
    collector: ProductRecorder,
    clock: Arc<marmot_observability::FakeClock>,
    tracker: AuditExpiryTracker,
    wall: SystemTime,
    mono: Instant,
}

impl HealthFixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let home = marmot_account::AccountHome::open(root.path());
        home.create_account("health-test-account").unwrap();
        let app = MarmotApp::with_relays_and_account_home(root.path(), Vec::new(), home).unwrap();
        let (collector, clock) = marmot_observability::configured();
        clock.mono.store(1000, Ordering::Relaxed);
        Self {
            root,
            app,
            collector: collector.into(),
            clock,
            tracker: AuditExpiryTracker::default(),
            wall: SystemTime::now(),
            mono: Instant::now(),
        }
    }

    fn reopen(self) -> Self {
        drop(self.app);
        let home = marmot_account::AccountHome::open(self.root.path());
        let app =
            MarmotApp::with_relays_and_account_home(self.root.path(), Vec::new(), home).unwrap();
        Self {
            app,
            tracker: AuditExpiryTracker::default(),
            ..self
        }
    }

    fn segment(&self, index: u64, modified_secs: u64) -> PathBuf {
        let path = self
            .app
            .account_dir("health-test-account")
            .join(format!("audit-{}-v4-seg{index:06}.jsonl", "a".repeat(32)));
        fs::write(&path, b"local audit data").unwrap();
        age(&path, self.wall + Duration::from_secs(modified_secs));
        path
    }

    async fn sweep_while_opening(
        &mut self,
        account: &str,
        wall: u64,
        mono: u64,
        retire: impl Fn(&Path) -> bool + Clone + Send + 'static,
    ) {
        let slot = self.app.audit_recorder_slot(account);
        let (ready, waiting) = tokio::sync::oneshot::channel();
        let (release, done) = tokio::sync::oneshot::channel();
        let opening = tokio::task::spawn_blocking(move || {
            let _guard = slot.lock().unwrap();
            ready.send(()).unwrap();
            done.blocking_recv().unwrap();
        });
        waiting.await.unwrap();
        self.sweep(wall, mono, retire).await;
        release.send(()).unwrap();
        opening.await.unwrap();
    }

    async fn sweep(
        &mut self,
        wall_offset: u64,
        mono_offset: u64,
        retire: impl Fn(&Path) -> bool + Clone + Send + 'static,
    ) {
        let health_count = || {
            self.collector
                .test_payloads()
                .iter()
                .filter(|row| row["eventName"] == "mdk_maintenance_health")
                .count()
        };
        let before = health_count();
        self.clock.mono.fetch_add(1000, Ordering::Relaxed);
        self.clock.wall.fetch_add(1, Ordering::Relaxed);
        let now = self.wall + DAY + Duration::from_secs(wall_offset);
        let cutoff = cutoff_ms(now, DAY);
        let lifecycle = crate::runtime::RuntimeSharedServices::default().lifecycle();
        let root = self.root.path().to_owned();
        let result = retire_scanned(
            &self.app,
            &lifecycle,
            &mut lifecycle.subscribe_shutdown(),
            self.tracker.begin(&self.collector),
            move |stopped, candidate| scan_root(&root, cutoff, stopped, candidate),
            move |app, path| {
                // Inject a successful no-op at the retirement boundary. Every
                // other candidate goes through real expiry and unlink.
                if retire(path) {
                    app.retire_audit_file(path, Retire::Expire, cutoff)
                } else {
                    Ok(Retirement::Unchanged)
                }
            },
        )
        .await
        .unwrap();
        let report = result.1.as_ref().is_some_and(|o| permit_valid(&o.permit));
        self.tracker.finish(
            result,
            now,
            self.mono + Duration::from_secs(mono_offset),
            Some(1),
            cutoff,
        );
        if report {
            assert_eq!(
                health_count(),
                before + 1,
                "each sweep emits a fresh health row"
            );
        }
    }

    fn health(&self, outcome: &str, age: &str, due: &str, completed: &str) {
        let rows = self.collector.test_payloads();
        let row = rows
            .iter()
            .rev()
            .find(|row| row["eventName"] == "mdk_maintenance_health")
            .expect("an opted-in sweep must export a health sample");
        assert_eq!(
            row["props"],
            serde_json::json!({
                "operation": "audit_expiry",
                "outcome": outcome,
                "due_age_bucket": age,
                "due_count_bucket": due,
                "completed_bucket": completed,
                "count_bucket": "1",
                "partial": "true",
                "schema_version": "mdk-product-v1",
                "device_class": "desktop",
                "host_surface": "native",
                "environment": "development",
            })
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_expiry_health_distinguishes_draining_from_an_oldest_segment_starving() {
    let mut draining = HealthFixture::new();
    let mut starving = HealthFixture::new();
    for fixture in [&draining, &starving] {
        marmot_observability::grant(&fixture.collector);
        for i in 1..=7 {
            fixture.segment(i, i);
        }
    }
    for wave in 0..3 {
        let at = 100 + 3600 * wave;
        let allowed = move |path: &Path, limit: u64| {
            let segment = path.file_stem().unwrap().to_str().unwrap();
            let sequence = segment
                .rsplit_once("-seg")
                .unwrap()
                .1
                .parse::<u64>()
                .unwrap();
            sequence <= limit
        };
        draining
            .sweep(at, 3600 * wave, move |path| allowed(path, 2 + wave * 2))
            .await;
        starving
            .sweep(at, 3600 * wave, move |path| {
                !path
                    .file_stem()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .ends_with("000001")
                    && allowed(path, 3 + wave * 2)
            })
            .await;
        let due = ["3_5", "3_5", "1"][wave as usize];
        draining.health(
            "advancing",
            ["unknown", "le_60m", "le_2h"][wave as usize],
            due,
            "2",
        );
        let (state, age) = [
            ("advancing", "unknown"),
            ("due", "le_60m"),
            ("stalled", "le_2h"),
        ][wave as usize];
        starving.health(state, age, due, "2");
    }
    for fixture in [&mut draining, &mut starving] {
        fixture.sweep(10_900, 10_800, |_| true).await;
        fixture.health("advancing", "none", "0", "1");
        fixture.sweep(14_500, 14_400, |_| true).await;
        fixture.health("empty", "none", "0", "0");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_expiry_excludes_a_deadline_crossed_during_an_opening_hold() {
    let mut fixture = HealthFixture::new();
    marmot_observability::grant(&fixture.collector);
    let first = fixture.segment(1, 1);
    fixture.segment(2, 101);
    fixture
        .sweep_while_opening("health-test-account", 100, 0, |_| true)
        .await;

    fixture.health("deferred", "none", "0", "0");
    fs::remove_file(first).unwrap();
    fixture.sweep(3700, 3600, |_| false).await;
    fixture.health("unknown", "unknown", "1", "0");
    fixture.sweep(7300, 7200, |_| false).await;
    fixture.health("due", "le_60m", "1", "0");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_expiry_preserves_successor_age_across_an_unrelated_hold() {
    let mut fixture = HealthFixture::new();
    marmot_observability::grant(&fixture.collector);
    let first = fixture.segment(1, 1);
    fixture.segment(2, 2);
    fixture.sweep(100, 0, |_| false).await;
    fixture.sweep(7300, 7200, |_| false).await;
    fixture.sweep(10_900, 10_800, move |p| p == first).await;
    fixture.health("advancing", "gt_2h", "1", "1");

    let other = fixture.app.account_dir("opening-account");
    fs::create_dir_all(&other).unwrap();
    let held = other.join(format!("audit-{}-v4-seg000003.jsonl", "b".repeat(32)));
    fs::write(&held, b"local audit data").unwrap();
    age(&held, fixture.wall + Duration::from_secs(3));
    fixture
        .sweep_while_opening("opening-account", 14_500, 14_400, move |p| p == held)
        .await;

    fixture.health("due", "gt_2h", "1", "0");
    fixture.sweep(18_100, 18_000, |_| false).await;
    fixture.health("stalled", "gt_2h", "2", "0");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_expiry_excludes_sleep_before_a_successor_was_due() {
    let mut fixture = HealthFixture::new();
    marmot_observability::grant(&fixture.collector);
    let first = fixture.segment(1, 1);
    fixture.segment(2, 35_000);
    fixture.sweep(100, 0, |_| false).await;
    fixture.sweep(7300, 7200, |_| false).await;
    fixture.sweep(43_300, 7201, |_| false).await;
    fixture.sweep(43_301, 7202, move |p| p == first).await;
    fixture.health("advancing", "le_15m", "1", "1");
    fixture.sweep(43_302, 7203, |_| false).await;
    fixture.health("due", "le_15m", "1", "0");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_expiry_excludes_empty_sweeps_from_a_late_arrival() {
    for modified in [1, 7300] {
        let mut fixture = HealthFixture::new();
        marmot_observability::grant(&fixture.collector);
        fixture.sweep(100, 0, |_| false).await;
        fixture.sweep(7300, 7200, |_| false).await;
        fixture.segment(1, modified);
        fixture.sweep(10_900, 10_800, |_| false).await;
        fixture.health("unknown", "unknown", "1", "0");
        fixture.sweep(10_901, 10_801, |_| false).await;
        fixture.health("due", "le_15m", "1", "0");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_expiry_health_advances_when_a_successor_becomes_due() {
    let mut fixture = HealthFixture::new();
    marmot_observability::grant(&fixture.collector);
    let first = fixture.segment(1, 1);
    let second = fixture.segment(2, 100);
    fixture.segment(3, 3700);

    fixture.sweep(100, 0, |_| false).await;
    fixture.sweep(3700, 3600, move |path| path == first).await;
    fixture.health("advancing", "le_60m", "1", "1");

    // The clocks remain comparable at both inclusive limits.
    fixture
        .sweep(10_895, 10_800, move |path| path == second)
        .await;
    fixture.health("advancing", "le_2h", "1", "1");

    fixture.sweep(14_505, 14_400, |_| false).await;
    fixture.health("due", "gt_2h", "1", "0");
    fixture.sweep(21_705, 18_000, |_| false).await;
    fixture.health("stalled", "gt_2h", "1", "0");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_expiry_health_ages_a_noop_and_resets_for_reopen_and_clock_changes() {
    let mut fixture = HealthFixture::new();
    marmot_observability::grant(&fixture.collector);
    fixture.segment(1, 100);
    fixture.sweep(100, 0, |_| false).await;
    fixture.health("deferred", "none", "0", "0");
    fixture.sweep(101, 1, |_| false).await;
    fixture.health("due", "le_15m", "1", "0");
    fixture.sweep(3701, 3601, |_| false).await;
    fixture.health("due", "le_2h", "1", "0");
    fixture.sweep(7301, 7201, |_| false).await;
    fixture.health("stalled", "gt_2h", "1", "0");

    fixture = fixture.reopen();
    fixture.sweep(10_901, 10_801, |_| false).await;
    fixture.health("unknown", "unknown", "1", "0");
    fixture.sweep(14_501, 14_401, |_| false).await;
    fixture.health("due", "le_60m", "1", "0");
    fixture.sweep(100_000, 14_402, |_| false).await;
    fixture.health("due", "le_2h", "1", "0");
    fixture.sweep(15_000, 14_403, |_| false).await;
    fixture.health("unknown", "unknown", "1", "0");

    fixture
        .sweep_while_opening("health-test-account", 18_600, 18_003, |_| true)
        .await;
    fixture.health("deferred", "none", "0", "0");

    fixture.sweep(20_400, 19_803, |_| false).await;
    fixture.health("unknown", "unknown", "1", "0");
    fixture.sweep(20_460, 19_863, |_| false).await;
    fixture.health("due", "le_15m", "1", "0");
    fixture.sweep(22_200, 21_603, |_| true).await;
    fixture.health("advancing", "none", "0", "1");

    // A broken scan is not empty just because it returned no candidates.
    fs::write(
        fixture.root.path().join(".wipe-tombstones"),
        b"not a directory",
    )
    .unwrap();
    fixture.sweep(25_800, 25_203, |_| true).await;
    fixture.health("failure", "unknown", "0", "0");
    fs::remove_file(fixture.root.path().join(".wipe-tombstones")).unwrap();

    let segment = fixture.segment(2, 200);
    let sealed = segment.with_file_name(
        segment
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .replace("-v4-", "-v5-"),
    );
    fs::rename(segment, &sealed).unwrap();
    let cursor = sealed.parent().unwrap().join(DELIVERY_STATE_DIR);
    fs::create_dir(&cursor).unwrap();
    fs::write(cursor.join("local-delivery.json"), b"invalid cursor").unwrap();
    fixture.sweep(29_400, 28_803, |_| true).await;
    fixture.health("failure", "unknown", "1", "0");
    fixture.sweep(33_000, 32_403, |_| true).await;
    fixture.health("failure", "le_60m", "1", "0");
    fixture.sweep(36_600, 36_003, |_| true).await;
    fixture.health("stalled_with_failure", "le_2h", "1", "0");
    assert!(sealed.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_expiry_younger_retirement_cannot_mask_an_older_arrival() {
    let mut fixture = HealthFixture::new();
    marmot_observability::grant(&fixture.collector);
    fixture.segment(2, 2);
    let younger = fixture.segment(3, 3);
    fixture.sweep(100, 0, |_| false).await;
    fixture.segment(1, 1);
    fixture.sweep(3700, 3600, move |p| p == younger).await;
    fixture.health("unknown", "unknown", "2", "1");
    fixture.sweep(7300, 7200, |_| true).await;
    fixture.health("advancing", "none", "0", "2");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_expiry_health_tracks_awake_time_and_external_retirement() {
    let mut fixture = HealthFixture::new();
    marmot_observability::grant(&fixture.collector);
    let first = fixture.segment(1, 1);
    fixture.segment(2, 2);
    fixture.sweep(100, 0, |_| false).await;
    fs::remove_file(first).unwrap();
    fixture.sweep(7300, 3600, |_| false).await;
    fixture.health("advancing", "le_60m", "1", "0");
    fixture.sweep(14_500, 7200, |_| false).await;
    fixture.health("due", "le_2h", "1", "0");
    fixture.sweep(21_700, 10_800, |_| false).await;
    fixture.health("stalled", "gt_2h", "1", "0");

    fixture.segment(1, 1);
    fixture.sweep(25_300, 14_400, |_| false).await;
    fixture.health("unknown", "unknown", "2", "0");

    let path = fixture.segment(3, 3);
    let other = fixture.app.account_dir("other-account");
    fs::create_dir_all(&other).unwrap();
    let younger = other.join(path.file_name().unwrap());
    fs::write(&younger, b"other").unwrap();
    age(&younger, fixture.wall + Duration::from_secs(4));
    fixture
        .sweep_while_opening("health-test-account", 28_900, 18_000, move |p| p != younger)
        .await;

    fixture.health("unknown", "unknown", "1", "0");
    let account = path.parent().unwrap();
    let tombstone = fixture.root.path().join(".wipe-tombstones/remnant");
    fs::create_dir_all(tombstone.parent().unwrap()).unwrap();
    fs::rename(account, tombstone).unwrap();
    assert!(matches!(
        fixture
            .app
            .retire_audit_file(&path, Retire::Expire, u64::MAX),
        Ok(Retirement::Deferred)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_expiry_suppresses_attempts_interrupted_by_shutdown() {
    for close_storage in [false, true] {
        let mut fixture = HealthFixture::new();
        marmot_observability::grant(&fixture.collector);
        let lifecycle = crate::runtime::RuntimeSharedServices::default().lifecycle();
        let worker = lifecycle.clone();
        let path = fixture.segment(1, 1);
        let result = retire_scanned(
            &fixture.app,
            &lifecycle,
            &mut lifecycle.subscribe_shutdown(),
            fixture.tracker.begin(&fixture.collector),
            move |_, send| {
                send(AuditCandidate {
                    path,
                    modified_ms: Some(1),
                });
                ExpiryScan::default()
            },
            move |app, path| {
                if close_storage {
                    app.close_storage().unwrap();
                    return app.retire_audit_file(path, Retire::Expire, u64::MAX);
                }
                worker.begin_shutdown();
                Ok(Retirement::Deferred)
            },
        )
        .await;
        assert!(
            lifecycle.is_stopping() || fixture.app.inner.storage_closed.load(Ordering::Acquire)
        );
        assert!(result.is_none());
        assert!(
            !fixture
                .collector
                .test_payloads()
                .iter()
                .any(|row| row["eventName"] == "mdk_maintenance_summary")
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_expiry_discards_a_scan_stopped_before_notification() {
    let mut fixture = HealthFixture::new();
    marmot_observability::grant(&fixture.collector);
    let lifecycle = crate::runtime::RuntimeSharedServices::default().lifecycle();
    let scanner = lifecycle.clone();
    let (_tx, mut pending) = watch::channel(false);
    let result = retire_scanned(
        &fixture.app,
        &lifecycle,
        &mut pending,
        fixture.tracker.begin(&fixture.collector),
        move |_, _| {
            scanner.begin_shutdown();
            ExpiryScan::default()
        },
        |_, _| panic!("no retirement expected"),
    )
    .await;
    assert!(result.is_none(), "a partial scan must not report empty");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_expiry_health_consent_and_payload_vocabulary() {
    let mut fixture = HealthFixture::new();
    fixture.segment(1, 1);
    fixture.sweep(100, 0, |_| false).await;
    assert!(fixture.collector.test_payloads().is_empty());
    marmot_observability::grant(&fixture.collector);
    fixture.sweep(3700, 3600, |_| false).await;
    fixture.health("unknown", "unknown", "1", "0");

    let payloads = fixture.collector.test_payloads();
    assert!(
        payloads
            .iter()
            .any(|row| row["eventName"] == "mdk_maintenance_summary"
                && row["props"]["operation"] == "audit_expiry"
                && row["props"]["outcome"] == "success"
                && row["props"]["duration_bucket"].is_string())
    );
    let payload = payloads
        .into_iter()
        .find(|row| row["eventName"] == "mdk_maintenance_health")
        .unwrap();
    assert!(fixture.collector.valid_payload_for_test(&payload));
    for property in [
        "account",
        "group",
        "message",
        "relay",
        "tracking_key",
        "path",
    ] {
        let mut invalid = payload.clone();
        invalid["props"][property] = serde_json::json!("not-a-dimension");
        assert!(
            !fixture.collector.valid_payload_for_test(&invalid),
            "{property}"
        );
    }
    let mut invalid = payload;
    invalid["props"]["operation"] = serde_json::json!("audit-health-test-account");
    assert!(!fixture.collector.valid_payload_for_test(&invalid));

    let collector = fixture.collector.clone();
    fixture
        .sweep(7300, 7200, move |_| {
            marmot_observability::wiring::revoke_memory(&collector);
            marmot_observability::grant(&collector);
            false
        })
        .await;
    assert!(fixture.collector.test_payloads().is_empty());
    fixture.sweep(10_900, 10_800, |_| false).await;
    fixture.health("unknown", "unknown", "1", "0");
}
