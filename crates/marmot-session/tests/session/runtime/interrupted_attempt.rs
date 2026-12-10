// A pass records `Attempting` before its bytes leave. If the process dies
// after the send and before the result is recorded, the relay may hold the
// commit and forward it to peers. After restart, the exact retry can draw a
// definite refusal that speaks only for the retry: strfry checks size and
// `created_at` age before its duplicate lookup. The pending commit must stay
// possibly exposed rather than roll back (mdk#1577, mdk#2332).
#[tokio::test]
async fn interrupted_commit_attempt_stays_possibly_exposed_after_restart() {
    let dir = relaxed_storage_dir().unwrap();
    let alice_path = dir.path().join("alice-interrupted.sqlite");
    let key_text = "marmot interrupted attempt key";
    let key = SqlCipherKey::new(key_text).unwrap();
    let mut alice = session(&alice_path, &key, b"alice-interrupted");
    let mut bob = session(
        dir.path().join("bob-interrupted.sqlite"),
        &key,
        b"bob-interrupted",
    );
    let created = alice
        .create_group(CreateGroupRequest {
            name: "interrupted attempt".into(),
            description: String::new(),
            members: vec![bob.fresh_key_package().await.unwrap()],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let group_id = created.group_id.clone();
    let (create_pending, welcome) = match &created.effects.publish[0] {
        PublishWork::GroupCreated { pending, welcomes } => (*pending, seal_and_bind(&mut alice, welcomes).await.remove(0)),
        other => panic!("expected GroupCreated publish work, got {other:?}"),
    };
    alice.confirm_published(create_pending).await.unwrap();
    bob.ingest(welcome).await.unwrap();

    let relay = TransportEndpoint("wss://interrupted-attempt.example".into());
    let adapter = RecordingAdapter::default();
    *adapter.inner.endpoint_gate.lock().unwrap() =
        Some((relay.clone(), Arc::new(tokio::sync::Semaphore::new(0))));
    let policy = StaticTransportRouting::new(vec![TransportEndpoint(
        "wss://interrupted-attempt-inbox.example".into(),
    )])
    .with_group_route(
        group_id.clone(),
        group_id.as_slice().to_vec(),
        vec![relay.clone()],
    );
    let wall = Arc::new(TestWallClock::new(100_000));
    let mut runtime = AccountDeviceRuntime::new(
        alice,
        adapter.clone(),
        policy.clone(),
        RecordingKeyPackages::default(),
    )
    .with_maintenance_sources(
        wall.clone(),
        Arc::new(TestMonotonicClock::default()),
        Arc::new(TestRandom::new(0)),
    );

    // The relay holds the attempt open; the process dies while it is in flight.
    let mut send = Box::pin(runtime.send(SendIntent::UpdateGroupData {
        group_id: group_id.clone(),
        name: Some("interrupted".into()),
        description: None,
    }));
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::select! {
            _ = async {
                while adapter.publishes().is_empty() {
                    tokio::task::yield_now().await;
                }
            } => {}
            result = &mut send => panic!("the attempt must remain in flight: {result:?}"),
        }
    })
    .await
    .unwrap();
    drop(send);
    drop(runtime);
    let sent = adapter.publishes()[0].message.clone();

    // The relay stored and forwarded the bytes before the process died, and
    // a peer applied them. Rolling the sender back would split the group.
    bob.ingest(sent.clone()).await.unwrap();
    let convergence_delay = bob
        .prepare_convergence_cutoff_delay_ms(&group_id)
        .unwrap()
        .expect("buffered commit must open a convergence pass");
    tokio::time::sleep(Duration::from_millis(convergence_delay.saturating_add(1))).await;
    bob.advance_convergence(&group_id).await.unwrap();
    assert_eq!(bob.epoch(&group_id).unwrap().0, 2);

    // After restart the relay refuses the exact retry with a final answer.
    *adapter.inner.endpoint_gate.lock().unwrap() = None;
    adapter.fail_endpoints_as(
        vec![relay.clone()],
        TransportEndpointFailureKind::TerminalRejected,
    );
    let reopen = || {
        AccountDeviceRuntime::new(
            session(&alice_path, &key, b"alice-interrupted"),
            adapter.clone(),
            policy.clone(),
            RecordingKeyPackages::default(),
        )
        .with_maintenance_sources(
            wall.clone(),
            Arc::new(TestMonotonicClock::default()),
            Arc::new(TestRandom::new(0)),
        )
    };
    let mut restarted = reopen();
    let stored = restarted.session().outbound_fanouts().unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(
        stored[0].target_status(0),
        Some(FanoutTargetStatus::Attempting)
    );
    assert!(
        stored[0].possible_exposure(),
        "an unfinished attempt may have reached the relay"
    );

    let refused = restarted.resume_outbound_fanouts().await.unwrap();
    assert!(
        refused.pending.is_empty(),
        "a refusal of the retry must not resolve the commit: {:?}",
        refused.pending
    );
    let fanouts = restarted.session().outbound_fanouts().unwrap();
    assert_eq!(fanouts.len(), 1);
    assert_eq!(
        fanouts[0].target_status(0),
        Some(FanoutTargetStatus::PossiblyExposed)
    );
    let pending = fanouts[0].pending_ref().expect("retry kept the staged Commit");
    let attempts = adapter.publishes();
    assert_eq!(attempts.len(), 2);
    assert_eq!(attempts[1].message.id, sent.id);
    assert_eq!(attempts[1].message.payload, sent.payload);

    wall.set(100_000 + READ_BACK_BOUND_SECS);
    adapter.answer_read_backs(relay.clone(), TransportReadBack::NotFound);
    let missed = restarted.resume_outbound_fanouts().await.unwrap();
    assert!(missed.pending.is_empty(), "{:?}", missed.pending);
    assert_eq!(
        adapter.read_backs(),
        vec![(sent.id.clone(), vec![relay.clone()])]
    );
    let attempts = adapter.publishes();
    assert_eq!(attempts.len(), 3);
    assert_eq!(attempts[2].message, sent);
    assert_eq!(attempts[2].target.endpoints(), std::slice::from_ref(&relay));

    // Fail the merge after the session has saved the exact read-back receipt.
    let connection = rusqlite::Connection::open(&alice_path).unwrap();
    storage_sqlite::open_hardened_sqlcipher(
        &connection,
        &key,
        storage_sqlite::SqlCipherHardening::cipher_only(),
    )
    .unwrap();
    connection
        .execute_batch(
            "CREATE TRIGGER fail_publication_merge BEFORE UPDATE OF epoch ON cgka_groups
             WHEN NEW.epoch > OLD.epoch
             BEGIN SELECT RAISE(ABORT, 'injected publication merge failure'); END;",
        )
        .unwrap();
    let accepted_at = 100_000 + READ_BACK_BOUND_SECS + 120;
    wall.set(accepted_at);
    adapter.answer_read_backs(relay.clone(), TransportReadBack::Found);
    let error = restarted.resume_outbound_fanouts().await.unwrap_err();
    assert!(
        matches!(
            error.as_engine_error(),
            Some(cgka_traits::EngineError::Storage(cgka_traits::StorageError::Backend(reason)))
                if reason.contains("injected publication merge failure")
        ),
        "{error:?}"
    );
    assert_eq!(
        restarted.session().group_record(&group_id).unwrap().epoch.0,
        1
    );
    assert_eq!(adapter.publishes().len(), 3, "no publish after the exact hit");
    drop(restarted);
    connection
        .execute_batch("DROP TRIGGER fail_publication_merge")
        .unwrap();
    drop(connection);

    let mut restarted = reopen();
    let stored = restarted.session().outbound_fanouts().unwrap();
    assert_eq!(stored[0].pending_ref(), Some(pending));
    assert_eq!(
        stored[0].target_acknowledgement(0),
        Some(cgka_traits::FanoutAcknowledgement::ReadBack)
    );
    assert_eq!(
        stored[0].first_acceptance_observation().unwrap().at_ms,
        accepted_at * 1_000
    );
    let recovered = restarted.resume_outbound_fanouts().await.unwrap();
    assert!(matches!(
        recovered.pending.as_slice(),
        [PendingResolution::Confirmed { pending: confirmed }] if *confirmed == pending
    ));
    assert_eq!(restarted.session().epoch(&group_id).unwrap().0, 2);
    assert!(restarted.session().outbound_fanouts().unwrap().is_empty());
    assert!(
        restarted.resume_outbound_fanouts().await.unwrap().pending.is_empty()
    );
    assert_eq!(adapter.read_backs(), vec![(sent.id, vec![relay]); 2]);
    assert_eq!(adapter.publishes().len(), 3);
}
