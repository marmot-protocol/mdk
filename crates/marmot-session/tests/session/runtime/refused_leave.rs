// A voluntary leave that every relay refuses on its first answer. Nobody
// holds the SelfRemove, so nobody will commit it: the leave goes out again as
// a fresh proposal, each time after a longer wait.

struct RefusedLeave {
    _dir: tempfile::TempDir,
    database: std::path::PathBuf,
    key: SqlCipherKey,
    clock: Arc<cgka_engine::convergence_clock::ManualConvergenceClock>,
    adapter: RecordingAdapter,
    group: GroupId,
}

impl RefusedLeave {
    fn open(&self) -> SelfUpdateRuntime {
        let bob = session_with_convergence_clock(&self.database, &self.key, b"bob", self.clock.clone());
        recording_runtime(bob, self.adapter.clone(), single_relay_routing(&self.group))
    }

    /// bob, a member of alice's group, asks to leave and every relay says no.
    async fn new() -> (Self, SelfUpdateRuntime) {
        let dir = relaxed_storage_dir().unwrap();
        let key = raw_test_key("marmot refused leave key");
        let database = dir.path().join("bob.sqlite");
        let clock = manual_convergence_clock();
        let mut alice = session(dir.path().join("alice.sqlite"), &key, b"alice");
        let mut bob = session_with_convergence_clock(&database, &key, b"bob", clock.clone());
        let group = joined_fanout_group(&mut alice, &mut bob, "refused leave").await;
        drop(bob);
        let fixture = Self {
            _dir: dir,
            database,
            key,
            clock,
            adapter: RecordingAdapter::default(),
            group,
        };
        fixture.adapter.accept_only_endpoints(vec![]);
        let mut runtime = fixture.open();
        let refused = runtime
            .send(SendIntent::Leave {
                group_id: fixture.group.clone(),
            })
            .await
            .unwrap();
        assert_eq!(refused.failures.len(), 1, "the caller learns of the refusal");
        assert_eq!(
            refused.pending_convergence,
            vec![fixture.group.clone()],
            "the refusal arms the scheduler"
        );
        assert_eq!(fixture.sent(), 1);
        (fixture, runtime)
    }

    fn sent(&self) -> usize {
        self.adapter.publishes().len()
    }

    /// The leave stays quiet until `wait_ms` after the last refusal, and then
    /// goes out exactly once.
    async fn sends_again_after(&self, runtime: &mut SelfUpdateRuntime, wait_ms: u64) {
        let before = self.sent();
        self.clock.advance_ms(wait_ms - 1);
        runtime.advance_convergence(&self.group).await.unwrap();
        assert_eq!(self.sent(), before, "sent again before {wait_ms} ms");
        self.clock.advance_ms(1);
        runtime.advance_convergence(&self.group).await.unwrap();
        assert_eq!(self.sent(), before + 1, "not sent again after {wait_ms} ms");
    }
}

#[tokio::test]
async fn a_leave_every_relay_refuses_is_sent_again_with_growing_waits() {
    let (fixture, mut runtime) = RefusedLeave::new().await;
    for wait_ms in [30_000, 60_000] {
        fixture.sends_again_after(&mut runtime, wait_ms).await;
    }
    // The wait outlives the process, and grows from where it was.
    drop(runtime);
    let mut runtime = fixture.open();
    for wait_ms in [
        120_000, 240_000, 480_000, 960_000, 1_920_000, 3_600_000, 3_600_000,
    ] {
        fixture.sends_again_after(&mut runtime, wait_ms).await;
    }

    // A relay that accepts one ends the retries: a member's Commit is next.
    fixture
        .adapter
        .accept_only_endpoints(vec![TransportEndpoint("wss://group-a.example".into())]);
    fixture.sends_again_after(&mut runtime, 3_600_000).await;
    let sent = fixture.sent();
    fixture.clock.advance_ms(2 * 3_600_000);
    runtime.advance_convergence(&fixture.group).await.unwrap();
    assert_eq!(fixture.sent(), sent, "an accepted leave is not sent again");
}

/// The process can die after the last refusal was saved and before the leave
/// heard of it. The stored fanout still holds the answer, so the next pass
/// hands it over.
#[tokio::test]
async fn a_refusal_saved_before_a_crash_still_reaches_the_leave() {
    use cgka_traits::LeaveRequestStorage;
    let (fixture, runtime) = RefusedLeave::new().await;
    fixture
        .adapter
        .accept_only_endpoints(vec![TransportEndpoint("wss://group-a.example".into())]);
    let request = fixture.adapter.publishes()[0].clone();
    drop(runtime);
    let storage = SqliteAccountStorage::open_encrypted(&fixture.database, &fixture.key).unwrap();
    let mut leave = storage.leave_request(&fixture.group).unwrap().unwrap();
    leave.last_proposed_epoch = leave.retry.take().map(|retry| retry.epoch);
    leave.last_proposal = Some(request.message.id.clone());
    storage.put_leave_request(&leave).unwrap();
    drop(storage);
    let mut runtime = fixture.open();
    let endpoint = TransportEndpoint("wss://group-a.example".into());
    let mut saved =
        OutboundFanout::stage(request, None, Some(fixture.group.clone()), 100_000).unwrap();
    saved.mark_attempt_started_at(0, 100_000).unwrap();
    saved.record_target_failure(0, blocked(&endpoint)).unwrap();
    runtime.session().put_outbound_fanout(&saved).unwrap();

    let resumed = runtime.resume_outbound_fanouts().await.unwrap();
    assert_eq!(resumed.pending_convergence, vec![fixture.group.clone()]);
    assert!(runtime.session().outbound_fanouts().unwrap().is_empty());
    fixture.sends_again_after(&mut runtime, 30_000).await;
}

/// bob asks to leave while a peer's commit still settles, so the leave queues,
/// and no relay will take it. The next pass drains it.
async fn queued_leave(
    database: &std::path::Path,
    key: &SqlCipherKey,
    adapter: &RecordingAdapter,
    has_route: bool,
) -> (SelfUpdateRuntime, GroupId) {
    let clock = manual_convergence_clock();
    let mut alice = session(database.with_file_name("alice.sqlite"), key, b"alice");
    let mut bob = session_with_convergence_clock(database, key, b"bob", clock.clone());
    let group = joined_fanout_group(&mut alice, &mut bob, "drained leave").await;
    buffer_peer_update(&mut bob, &mut alice, &group).await;
    adapter.accept_only_endpoints(vec![]);
    let routing = if has_route {
        single_relay_routing(&group)
    } else {
        StaticTransportRouting::new(vec![])
    };
    let mut runtime = recording_runtime(bob, adapter.clone(), routing);
    let leave = runtime
        .send(SendIntent::Leave {
            group_id: group.clone(),
        })
        .await
        .unwrap();
    assert_eq!(leave.queued.len(), 1, "waits for the group to settle");
    clock.advance_ms(cgka_engine::canonicalization::V1_SETTLEMENT_QUIESCENCE_MS + 200);
    (runtime, group)
}

/// Whether its relays refuse a drained leave or the group has no relay to send
/// to, the durable request owns the next attempt.
#[tokio::test]
async fn a_drained_leave_that_reaches_no_relay_leaves_nothing_queued() {
    for has_route in [true, false] {
        let dir = relaxed_storage_dir().unwrap();
        let key = raw_test_key("marmot drained leave key");
        let adapter = RecordingAdapter::default();
        let (mut runtime, group) =
            queued_leave(&dir.path().join("bob.sqlite"), &key, &adapter, has_route).await;

        let drained = runtime.advance_convergence(&group).await.unwrap();
        assert_eq!(drained.failures.len(), 1, "has_route: {has_route}");
        assert_eq!(adapter.publishes().len(), usize::from(has_route));
        assert!(drained.pending_convergence.contains(&group));
        assert!(!runtime.has_queued_outbound_intents(&group).unwrap());
        assert_eq!(
            runtime.leave_redrive_delay_ms(&group).unwrap(),
            Some(30_000)
        );
    }
}

/// With no route there is no fanout to repeat the report from, so a refusal
/// that storage did not take leaves the leave waiting for the next epoch. It
/// must wait quietly: a queued row beside the request would wake the scheduler
/// for a drain that the leave gate stops, also after a restart.
#[tokio::test]
async fn a_drained_leave_whose_refusal_is_not_stored_keeps_nothing_awake() {
    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("marmot unstored refusal key");
    let database = dir.path().join("bob.sqlite");
    let adapter = RecordingAdapter::default();
    let (mut runtime, group) = queued_leave(&database, &key, &adapter, false).await;
    let connection = rusqlite::Connection::open(&database).unwrap();
    storage_sqlite::open_hardened_sqlcipher(
        &connection,
        &key,
        storage_sqlite::SqlCipherHardening::cipher_only(),
    )
    .unwrap();
    connection
        .execute_batch(
            "CREATE TRIGGER fail_leave_refusal BEFORE INSERT ON cgka_leave_requests
             WHEN CAST(NEW.record AS TEXT) LIKE '%failed_attempts%'
             BEGIN SELECT RAISE(ABORT, 'injected leave refusal failure'); END;",
        )
        .unwrap();
    drop(connection);

    let drained = runtime.advance_convergence(&group).await.unwrap();
    assert_eq!(drained.failures.len(), 1);
    drop(runtime);
    let bob = session(&database, &key, b"bob");
    let mut runtime = recording_runtime(bob, adapter, StaticTransportRouting::new(vec![]));
    runtime.advance_convergence(&group).await.unwrap();
    assert!(runtime.leave_in_progress(&group).unwrap());
    assert!(!runtime.has_queued_outbound_intents(&group).unwrap());
    assert_eq!(runtime.leave_redrive_delay_ms(&group).unwrap(), None);
}
