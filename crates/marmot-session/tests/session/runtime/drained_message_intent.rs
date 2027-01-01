// mdk#2332: the queued intent a drained application message was prepared from.
//
// The drain prepares a queued message once and stages it in a frozen fanout
// that names the intent. The intent stays queued until the message resolves,
// on whichever pass that is: a relay accepted it, or every relay refused it
// for good. Until then it is in flight, after a restart too, so no drain
// prepares it a second time.

/// Every distinct event the adapter was asked to publish.
fn published_ids(adapter: &RecordingAdapter) -> std::collections::HashSet<MessageId> {
    adapter
        .publishes()
        .iter()
        .map(|publish| publish.message.id.clone())
        .collect()
}

async fn queue_message(runtime: &mut FloorRuntime, fixture: &FloorFixture, payload: &[u8]) -> String {
    let sender = hex::encode(runtime.session().self_id().as_slice());
    let payload = app_payload_for(&sender, payload);
    let id = MarmotAppEvent::decode(&payload).unwrap().id;
    runtime
        .queue_app_message_with_audit_context(
            fixture.group_id.clone(),
            payload,
            None,
            Default::default())
        .await
        .unwrap();
    id
}

fn assert_replayed_once(adapter: &RecordingAdapter, first: &TransportPublishRequest) {
    let publishes = adapter.publishes();
    assert_eq!(publishes.len(), 2);
    assert_eq!(&publishes[0], first);
    assert_eq!(&publishes[1], first);
}

fn assert_drained_publication(
    effects: &AccountDeviceEffects,
    group: &GroupId,
    app_id: &str,
    message: &MessageId,
) {
    assert!(effects.failed_app_messages.is_empty());
    let [published] = effects.published_app_messages.as_slice() else {
        panic!("expected one publication: {:?}", effects.published_app_messages);
    };
    assert_eq!(&published.group_id, group);
    assert_eq!(published.app_event_id, app_id);
    assert_eq!(&published.message_id, message);
}

fn queued(runtime: &FloorRuntime, fixture: &FloorFixture) -> bool {
    runtime
        .has_queued_outbound_intents(&fixture.group_id)
        .unwrap()
}

/// A first attempt no relay answered leaves the intent queued and named by
/// the stored fanout. The retry resolves it: accepted, or refused for good,
/// also when the relay may have received the first attempt or an earlier send
/// of the same call. Either way the intent retires with that pass, and the
/// next drain prepares nothing.
#[tokio::test]
async fn a_drained_message_retried_to_an_answer_is_prepared_once() {
    type Answer = fn(&TransportEndpoint) -> TransportEndpointFailure;
    let refused_after_timeout: Answer = |relay| TransportEndpointFailure {
        kind: TransportEndpointFailureKind::PossiblyExposed,
        ..blocked(relay)
    };
    for (name, first_answer, refusal) in [
        ("drained-retry-accepted", unreachable as Answer, None),
        ("drained-retry-refused", unreachable, Some(blocked as Answer)),
        ("drained-timeout-refused", timed_out, Some(blocked)),
        ("drained-refused-in-call", timed_out, Some(refused_after_timeout)),
    ] {
        let relay = TransportEndpoint(format!("wss://{name}.example"));
        let (fixture, alice) = FloorFixture::new(name, &[&relay]).await;
        let adapter = RecordingAdapter::default();
        let mut answers = vec![first_answer(&relay)];
        answers.extend(refusal.map(|refusal| refusal(&relay)));
        adapter.script_failures(relay.clone(), answers);
        let mut runtime = fixture.runtime(alice, &adapter);
        let app_id = queue_message(&mut runtime, &fixture, b"queued").await;

        let first_pass = runtime.advance_convergence(&fixture.group_id).await.unwrap();
        assert!(first_pass.published_app_messages.is_empty(), "{name}");
        assert!(first_pass.failed_app_messages.is_empty(), "{name}");
        let [first] = <[_; 1]>::try_from(adapter.publishes()).unwrap();
        let stored = runtime.session().outbound_fanouts().unwrap();
        assert_eq!(stored.len(), 1, "{name}");
        assert!(stored[0].queued_intent_id().is_some(), "{name}");
        assert!(queued(&runtime, &fixture), "{name}: nothing answered yet");

        fixture.wall.set(fixture.wall.now().0 + HOUR);
        let answer = runtime.advance_convergence(&fixture.group_id).await.unwrap();
        assert_replayed_once(&adapter, &first);
        if refusal.is_some() {
            assert!(answer.published_app_messages.is_empty());
            assert_eq!(answer.failed_app_messages, [marmot_session::FailedApplicationMessage {
                group_id: fixture.group_id.clone(),
                app_event_id: app_id,
                message_id: first.message.id,
                reason: "insufficient publish acknowledgements".into(),
            }]);
        } else {
            assert_drained_publication(&answer, &fixture.group_id, &app_id, &first.message.id);
            runtime.acknowledge_published_app_messages(&answer.published_app_messages).unwrap();
        }
        assert!(!queued(&runtime, &fixture), "{name}: the answer retires it");
        runtime.advance_convergence(&fixture.group_id).await.unwrap();
        assert_eq!(adapter.publishes().len(), 2, "{name}: no third send");
    }
}

/// The process dies while the first attempt is in flight. After the restart
/// the fanout's retry is accepted and retires the intent its record names,
/// so the drain that follows prepares nothing.
#[tokio::test]
async fn a_drained_message_sent_before_a_crash_is_prepared_once() {
    let relay = TransportEndpoint("wss://drained-crash.example".into());
    let (fixture, alice) = FloorFixture::new("drained-crash", &[&relay]).await;
    let adapter = RecordingAdapter::default();
    adapter.gate_endpoint(relay.clone());
    let mut runtime = fixture.runtime(alice, &adapter);
    let app_id = queue_message(&mut runtime, &fixture, b"queued").await;
    crash_when(runtime.advance_convergence(&fixture.group_id), || {
        !adapter.publishes().is_empty()
    })
    .await;
    let [first] = <[_; 1]>::try_from(adapter.publishes()).unwrap();
    drop(runtime);

    *adapter.inner.endpoint_gate.lock().unwrap() = None;
    let mut restarted = fixture.runtime(fixture.reopen(), &adapter);
    let answer = restarted
        .advance_convergence(&fixture.group_id)
        .await
        .unwrap();

    assert!(!queued(&restarted, &fixture));
    assert_drained_publication(&answer, &fixture.group_id, &app_id, &first.message.id);
    assert_replayed_once(&adapter, &first);
    restarted.acknowledge_published_app_messages(&answer.published_app_messages).unwrap();
    restarted.advance_convergence(&fixture.group_id).await.unwrap();
    assert_eq!(adapter.publishes().len(), 2);
}

/// After a restart with the message still unanswered, the intent is in
/// flight: a drain of the group, even one no stalled fanout holds back,
/// prepares nothing.
#[tokio::test]
async fn a_drained_message_still_unanswered_after_a_restart_is_in_flight() {
    let relay = TransportEndpoint("wss://drained-unanswered.example".into());
    let (fixture, alice) = FloorFixture::new("drained-unanswered", &[&relay]).await;
    let adapter = RecordingAdapter::default();
    adapter.unavailable(vec![relay.clone()]);
    let mut runtime = fixture.runtime(alice, &adapter);
    queue_message(&mut runtime, &fixture, b"queued").await;
    runtime.advance_convergence(&fixture.group_id).await.unwrap();
    drop(runtime);

    let mut restarted = fixture.runtime(fixture.reopen(), &adapter);
    let _ = restarted
        .session_mut()
        .ensure_group_hydrated(&fixture.group_id)
        .unwrap();
    let effects = restarted
        .session_mut()
        .advance_convergence(&fixture.group_id)
        .await
        .unwrap();

    assert!(effects.publish.is_empty(), "{:?}", effects.publish);
    assert!(queued(&restarted, &fixture));
    assert_eq!(published_ids(&adapter).len(), 1);
}

/// The intent cannot be retired when its message is accepted. The app's
/// acknowledgement of the message then keeps the fanout, the intent's only
/// durable link to the sent message. After a restart, with the retirement
/// still failing and nothing in memory, the drain reads that link and
/// prepares nothing; this is also what a Welcome that makes the group live
/// without hydrating it relies on. The first pass whose retirement succeeds
/// retires the intent, and only then does an acknowledgement delete the
/// fanout.
#[tokio::test]
async fn a_drained_message_whose_intent_fails_to_retire_is_prepared_once() {
    let relay = TransportEndpoint("wss://drained-cleanup.example".into());
    let (fixture, alice) = FloorFixture::new("drained-cleanup", &[&relay]).await;
    let adapter = RecordingAdapter::default();
    let mut runtime = fixture.runtime(alice, &adapter);
    queue_message(&mut runtime, &fixture, b"queued").await;
    let connection = rusqlite::Connection::open(&fixture.alice_path).unwrap();
    storage_sqlite::open_hardened_sqlcipher(
        &connection,
        &raw_test_key(FLOOR_KEY),
        storage_sqlite::SqlCipherHardening::cipher_only(),
    )
    .unwrap();
    connection
        .execute_batch(
            "CREATE TRIGGER fail_intent_retirement BEFORE DELETE ON cgka_queued_outbound
             BEGIN SELECT RAISE(ABORT, 'injected intent retirement failure'); END;",
        )
        .unwrap();

    let sent = runtime.advance_convergence(&fixture.group_id).await.unwrap();
    assert_eq!(sent.published_app_messages.len(), 1);
    runtime
        .acknowledge_published_app_messages(&sent.published_app_messages)
        .unwrap();
    assert!(queued(&runtime, &fixture));
    assert_eq!(runtime.session().outbound_fanouts().unwrap().len(), 1);
    drop(runtime);

    let mut restarted = fixture.runtime(fixture.reopen(), &adapter);
    restarted
        .advance_convergence(&fixture.group_id)
        .await
        .unwrap();
    assert!(queued(&restarted, &fixture));
    assert_eq!(published_ids(&adapter).len(), 1, "still in flight");

    connection
        .execute_batch("DROP TRIGGER fail_intent_retirement;")
        .unwrap();
    drop(connection);
    let resumed = restarted
        .advance_convergence(&fixture.group_id)
        .await
        .unwrap();
    assert!(!queued(&restarted, &fixture));
    restarted
        .acknowledge_published_app_messages(&resumed.published_app_messages)
        .unwrap();
    assert!(restarted.session().outbound_fanouts().unwrap().is_empty());
    restarted
        .advance_convergence(&fixture.group_id)
        .await
        .unwrap();
    assert_eq!(published_ids(&adapter).len(), 1, "prepared once");
}
