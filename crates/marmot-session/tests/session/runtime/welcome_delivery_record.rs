// The sender's view of each outbound Welcome's delivery (mdk#1706).

use cgka_traits::maintenance::{
    WelcomeCancelReason, WelcomeDeliveryProblem, WelcomeDeliveryState, WelcomeRelayCounts,
};

/// An invite's Welcome is listed from its first attempt: whom it is for, the
/// commit that added them, and how its relays answered, by count. A retry a
/// relay stores reads as `RelayAccepted`, and each attempt queues its group
/// and recipient once for the host to read again.
#[tokio::test]
async fn a_welcome_delivery_follows_its_attempts_until_a_relay_stores_it() {
    let dir = relaxed_storage_dir().unwrap();
    let OwedInviteWelcome {
        mut runtime,
        adapter,
        wall,
        group_id,
        welcome,
    } = owed_invite_welcome(dir.path()).await;
    let TransportEnvelope::Welcome { recipient } = welcome.envelope.clone() else {
        unreachable!("the fixture's Welcome")
    };

    let delivery = delivery_of_id(&runtime, &welcome.id);
    assert_eq!(delivery.record.group_id, group_id);
    assert_eq!(delivery.record.recipient, recipient);
    assert!(
        delivery.record.origin_commit_id.is_some(),
        "an invite's commit"
    );
    assert_eq!(delivery.record.attempts, 1);
    assert_eq!(
        delivery.state,
        WelcomeDeliveryState::Sending {
            last_problem: Some(WelcomeDeliveryProblem::RelaysUnreachable)
        }
    );
    assert_eq!(
        delivery.record.relays,
        WelcomeRelayCounts {
            total: 1,
            unreachable: 1,
            ..WelcomeRelayCounts::default()
        }
    );
    assert_eq!(
        runtime.take_welcome_delivery_changes(),
        vec![(group_id.clone(), recipient.clone())]
    );
    assert!(runtime.take_welcome_delivery_changes().is_empty());

    adapter.accept_only_endpoints(vec![
        TransportEndpoint("wss://group.example".into()),
        TransportEndpoint("wss://carol-inbox.example".into()),
    ]);
    wall.set(300_100);
    runtime.run_due_maintenance().await.unwrap();

    let delivery = delivery_of_id(&runtime, &welcome.id);
    assert_eq!(delivery.state, WelcomeDeliveryState::RelayAccepted);
    assert_eq!(delivery.record.attempts, 2);
    assert_eq!(delivery.record.accepted_at, Some(Timestamp(300_100)));
    assert_eq!(
        delivery.record.relays,
        WelcomeRelayCounts {
            total: 1,
            accepted: 1,
            ..WelcomeRelayCounts::default()
        }
    );
    assert_eq!(
        runtime.take_welcome_delivery_changes(),
        vec![(group_id, recipient)]
    );
}

/// A relay that refuses the Welcome reads as a refusal, not as a relay that
/// gave no answer, whether it refuses for good or for now.
#[tokio::test]
async fn a_relay_that_refuses_a_welcome_is_counted_as_refused() {
    for (kind, category) in [
        (
            TransportEndpointFailureKind::TerminalRejected,
            TransportEndpointRejectionCategory::Blocked,
        ),
        (
            TransportEndpointFailureKind::RetryableUnavailable,
            TransportEndpointRejectionCategory::RateLimited,
        ),
    ] {
        let dir = relaxed_storage_dir().unwrap();
        let adapter = RecordingAdapter::default();
        adapter.refuse_at_endpoints(
            vec![TransportEndpoint("wss://carol-inbox.example".into())],
            kind,
            category,
        );
        let OwedInviteWelcome {
            runtime, welcome, ..
        } = owed_invite_welcome_through(dir.path(), adapter).await;

        let delivery = delivery_of_id(&runtime, &welcome.id);
        assert_eq!(
            delivery.state,
            WelcomeDeliveryState::Sending {
                last_problem: Some(WelcomeDeliveryProblem::RefusedByRelays)
            },
            "{category:?}"
        );
        assert_eq!(
            delivery.record.relays,
            WelcomeRelayCounts {
                total: 1,
                refused: 1,
                ..WelcomeRelayCounts::default()
            },
            "{category:?}"
        );
    }
}

/// The state is read from the engine's Welcome row, never stored: a Welcome
/// withdrawn, or marked delivered behind the runtime's back, reads so at
/// once, with no update in between.
#[tokio::test]
async fn a_welcome_delivery_state_is_read_from_the_engines_row() {
    let dir = relaxed_storage_dir().unwrap();
    let OwedInviteWelcome {
        runtime, welcome, ..
    } = owed_invite_welcome(dir.path()).await;
    runtime
        .session()
        .mark_sent_welcome_delivered(&welcome.id)
        .unwrap();
    assert_eq!(
        delivery_of_id(&runtime, &welcome.id).state,
        WelcomeDeliveryState::RelayAccepted
    );

    let dir = relaxed_storage_dir().unwrap();
    let OwedInviteWelcome {
        runtime, welcome, ..
    } = owed_invite_welcome(dir.path()).await;
    runtime.withdraw_welcome(&welcome.id).unwrap();
    assert_eq!(
        delivery_of_id(&runtime, &welcome.id).state,
        WelcomeDeliveryState::Cancelled {
            reason: WelcomeCancelReason::Withdrawn
        }
    );
}

/// A raw connection to the owed-invite fixture's database in `dir`, for
/// putting it in a state no runtime call makes.
fn owed_invite_database(dir: &std::path::Path) -> rusqlite::Connection {
    let database = dir.join("alice.sqlite");
    // These deliberate fault/corruption writes remain outside the counted
    // storage connection; readers must invalidate on their data-version move.
    storage_sqlite::expect_uncounted_writes_for_test(&database);
    let connection = rusqlite::Connection::open(database).unwrap();
    storage_sqlite::open_hardened_sqlcipher(
        &connection,
        &raw_test_key("marmot welcome withdrawal key"),
        storage_sqlite::SqlCipherHardening::cipher_only(),
    )
    .unwrap();
    connection
}

/// A relay acceptance saved before its delivered mark landed (the mark
/// failed, or the process stopped between them) reads as `Sending` with an
/// accepted relay counted, which is true: the engine may still send it. The
/// next maintenance pass marks it delivered from the saved acceptance, and
/// the change is queued for the host.
#[tokio::test]
async fn a_saved_acceptance_reads_as_sending_until_maintenance_marks_it_delivered() {
    let dir = relaxed_storage_dir().unwrap();
    let OwedInviteWelcome {
        mut runtime,
        wall,
        group_id,
        welcome,
        ..
    } = owed_invite_welcome(dir.path()).await;
    let mut fanout = welcome_fanout(&runtime, &welcome).unwrap();
    for target in &mut fanout.targets {
        target.state = cgka_traits::maintenance::TransportFanoutAttemptState::Accepted;
    }
    let mut record = delivery_of_id(&runtime, &welcome.id).record;
    record.relays = WelcomeRelayCounts {
        total: 1,
        accepted: 1,
        ..WelcomeRelayCounts::default()
    };
    runtime.session().put_transport_fanout(&fanout).unwrap();
    runtime.session().put_welcome_delivery_record(&record).unwrap();
    let delivery = delivery_of_id(&runtime, &welcome.id);
    assert!(
        matches!(delivery.state, WelcomeDeliveryState::Sending { .. }),
        "{delivery:?}"
    );
    assert_eq!(delivery.record.relays.accepted, 1);
    runtime.take_welcome_delivery_changes();

    wall.set(300_100);
    runtime.run_due_maintenance().await.unwrap();

    assert_eq!(
        delivery_of_id(&runtime, &welcome.id).state,
        WelcomeDeliveryState::RelayAccepted
    );
    assert_eq!(
        runtime.take_welcome_delivery_changes(),
        vec![(group_id, record.recipient)]
    );
}

/// A pass whose Welcome's delivery record cannot be read saves nothing: the
/// retry record never moves ahead of the counts it is saved with.
#[tokio::test]
async fn a_pass_whose_delivery_record_cannot_be_read_leaves_its_retry_record_alone() {
    let dir = relaxed_storage_dir().unwrap();
    let OwedInviteWelcome {
        mut runtime,
        adapter,
        wall,
        welcome,
        ..
    } = owed_invite_welcome(dir.path()).await;
    let before = welcome_fanout(&runtime, &welcome).unwrap();
    owed_invite_database(dir.path())
        .execute_batch("UPDATE cgka_welcome_delivery_ledger SET record = x'00';")
        .unwrap();
    adapter.accept_only_endpoints(vec![
        TransportEndpoint("wss://group.example".into()),
        TransportEndpoint("wss://carol-inbox.example".into()),
    ]);

    wall.set(300_100);
    let _ = runtime.run_due_maintenance().await;

    assert_eq!(
        runtime.session().transport_fanout(&welcome.id).unwrap(),
        Some(before),
        "the retry record is not saved without its counts"
    );
}

/// A device link's Welcome past its deadline reads as undeliverable only
/// once nothing can still close it: while its relays' saved acceptance
/// awaits its delivered mark it still reads as being sent.
#[tokio::test]
async fn a_welcome_past_its_deadline_is_undeliverable_only_once_nothing_can_close_it() {
    let dir = relaxed_storage_dir().unwrap();
    let LinkWelcome {
        mut runtime,
        wall,
        welcome,
        ..
    } = link_welcome(dir.path(), false).await;
    // The fixture's session made the Welcome before the runtime ran, so the
    // runtime keeps no record of it; give it one as a runtime-made invite has.
    let facts = runtime
        .session()
        .outbound_welcome_audit_facts(&welcome.id)
        .unwrap()
        .unwrap();
    runtime
        .session()
        .put_welcome_delivery_record(&cgka_traits::maintenance::WelcomeDeliveryRecord {
            welcome_id: welcome.id.clone(),
            group_id: facts.group_id,
            recipient: facts.recipient,
            origin_commit_id: facts.origin_commit_id,
            created_at: Timestamp(300_000),
            attempts: 0,
            last_attempt_at: None,
            accepted_at: None,
            relays: WelcomeRelayCounts::default(),
            last_problem: None,
        })
        .unwrap();
    // The first pass fails, leaving a retry record.
    runtime.run_due_maintenance().await.unwrap();
    wall.set(300_200);
    assert!(matches!(
        delivery_of_id(&runtime, &welcome.id).state,
        WelcomeDeliveryState::Undeliverable { .. }
    ));

    save_welcome_acceptance(&runtime, &welcome);
    assert!(matches!(
        delivery_of_id(&runtime, &welcome.id).state,
        WelcomeDeliveryState::Sending { .. }
    ));
}

/// The delivery of `welcome`, as the runtime reads it now.
fn delivery_of_id(
    runtime: &WithdrawalRuntime,
    welcome: &MessageId,
) -> marmot_session::WelcomeDeliveryOutcome {
    runtime
        .welcome_delivery_outcomes(None, None)
        .unwrap()
        .into_iter()
        .flatten()
        .find(|outcome| &outcome.record.welcome_id == welcome)
        .expect("the Welcome's delivery is listed")
}

/// Carol's Welcome after its wave returned at the fast relay's acceptance and
/// was finished, with the slow relay's request held by `gate` as the
/// `remaining` pass.
struct SlowRelay {
    runtime: WithdrawalRuntime,
    wall: Arc<TestWallClock>,
    audit: std::path::PathBuf,
    welcome: MessageId,
    gate: Arc<tokio::sync::Semaphore>,
    remaining: marmot_session::PreparedWelcomePublishTask,
}

/// [`SlowRelay`] for `invite`, whose first pass's record is saved.
async fn slow_relay_still_answering(invite: TwoInboxInvite) -> SlowRelay {
    let TwoInboxInvite {
        mut runtime,
        adapter,
        wall,
        audit,
    } = invite;
    let (gate, welcome, mut completed) = run_until_fast_inbox_accepts(&mut runtime, &adapter).await;
    let remaining = completed.take_remaining().unwrap();
    runtime
        .finish_welcome_publish_task(completed)
        .await
        .unwrap();
    SlowRelay {
        runtime,
        wall,
        audit,
        welcome,
        gate,
        remaining,
    }
}

/// A raw connection to the detached fixture's database in `dir`.
fn detached_database(dir: &std::path::Path) -> rusqlite::Connection {
    let connection = rusqlite::Connection::open(dir.join("alice.sqlite")).unwrap();
    storage_sqlite::open_hardened_sqlcipher(
        &connection,
        &raw_test_key(DETACHED_KEY),
        storage_sqlite::SqlCipherHardening::cipher_only(),
    )
    .unwrap();
    connection
}

/// A slow relay's late acceptance is counted on the invite's delivery in the
/// same write as on its retry record, beside what the first pass's relays
/// answered: one that refused stays refused. It ends the first attempt, so
/// the attempt count and time stay the first pass's, and the change is
/// queued for the host.
#[tokio::test]
async fn a_slow_relays_late_acceptance_is_counted_on_the_invites_delivery() {
    const REFUSING_INBOX: &str = "wss://carol-refusing.example";
    let dir = relaxed_storage_dir().unwrap();
    let invite = inbox_invite(dir.path(), &[FAST_INBOX, REFUSING_INBOX, SLOW_INBOX]).await;
    invite.adapter.refuse_at_endpoints(
        vec![TransportEndpoint(REFUSING_INBOX.into())],
        TransportEndpointFailureKind::TerminalRejected,
        TransportEndpointRejectionCategory::Blocked,
    );
    let SlowRelay {
        mut runtime,
        wall,
        welcome,
        gate,
        remaining,
        ..
    } = slow_relay_still_answering(invite).await;
    let first = delivery_of_id(&runtime, &welcome);
    assert_eq!(first.state, WelcomeDeliveryState::RelayAccepted);
    assert_eq!(first.record.attempts, 1);
    assert_eq!(
        first.record.relays,
        WelcomeRelayCounts {
            total: 3,
            accepted: 1,
            refused: 1,
            unreachable: 1,
            ..WelcomeRelayCounts::default()
        },
        "the slow relay has not answered yet"
    );
    runtime.take_welcome_delivery_changes();

    wall.set(300_050);
    gate.add_permits(1);
    runtime
        .finish_welcome_publish_task(remaining.run().await)
        .await
        .unwrap();

    let late = delivery_of_id(&runtime, &welcome);
    assert_eq!(
        late.record.relays,
        WelcomeRelayCounts {
            total: 3,
            accepted: 2,
            refused: 1,
            ..WelcomeRelayCounts::default()
        }
    );
    assert_eq!(late.record.attempts, 1, "no new attempt");
    assert_eq!(late.record.last_attempt_at, first.record.last_attempt_at);
    assert_eq!(
        runtime.take_welcome_delivery_changes(),
        vec![(late.record.group_id, late.record.recipient)]
    );
}

/// A remaining pass whose delivery record cannot be read writes neither
/// record: the retry record and the delivery record stay as the first pass
/// left them, and no change is queued. Its finished row still reports the
/// late acceptance.
#[tokio::test]
async fn a_remaining_pass_whose_delivery_record_cannot_be_read_writes_neither_record() {
    let dir = relaxed_storage_dir().unwrap();
    let SlowRelay {
        mut runtime,
        audit,
        welcome,
        gate,
        remaining,
        ..
    } = slow_relay_still_answering(two_inbox_invite(dir.path()).await).await;
    let before = runtime
        .session()
        .transport_fanout(&welcome)
        .unwrap()
        .unwrap();
    let database = detached_database(dir.path());
    database
        .execute_batch("UPDATE cgka_welcome_delivery_ledger SET record = x'00';")
        .unwrap();
    runtime.take_welcome_delivery_changes();

    gate.add_permits(1);
    let _ = runtime
        .finish_welcome_publish_task(remaining.run().await)
        .await;

    assert_eq!(
        runtime.session().transport_fanout(&welcome).unwrap(),
        Some(before),
        "the retry record is not saved without its counts"
    );
    let stored: Vec<u8> = database
        .query_row(
            "SELECT record FROM cgka_welcome_delivery_ledger",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stored, vec![0], "the delivery record is not written");
    assert!(runtime.take_welcome_delivery_changes().is_empty());
    let rows = publish_rows(&audit, &welcome);
    let finished = &rows.last().unwrap()["event"];
    assert_eq!(finished["type"], "welcome_publish_finished", "{finished}");
    assert_eq!(finished["accepted_this_attempt_count"], 1, "{finished}");
    assert_eq!(
        finished["results"][0]["status"], "acknowledged",
        "{finished}"
    );
    assert!(
        finished["accepted_total_count"].is_null(),
        "no stored total: {finished}"
    );
}

/// A remaining pass cut short writes nothing: the delivery stays as its
/// first pass left it.
#[tokio::test]
async fn a_remaining_pass_cut_short_leaves_the_delivery_as_its_first_pass_did() {
    let dir = relaxed_storage_dir().unwrap();
    let SlowRelay {
        mut runtime,
        welcome,
        remaining,
        ..
    } = slow_relay_still_answering(two_inbox_invite(dir.path()).await).await;
    let first = delivery_of_id(&runtime, &welcome);
    runtime.take_welcome_delivery_changes();

    runtime.abandon_welcome_publish_task(remaining.message_ids());
    drop(remaining);

    assert_eq!(delivery_of_id(&runtime, &welcome), first);
    assert!(runtime.take_welcome_delivery_changes().is_empty());
}

/// A Welcome with no delivery record, as one sent before the upgrade, gets
/// none from a late acceptance, which still lands on its retry record.
#[tokio::test]
async fn a_late_acceptance_of_a_welcome_with_no_delivery_record_makes_none() {
    let dir = relaxed_storage_dir().unwrap();
    let SlowRelay {
        mut runtime,
        welcome,
        gate,
        remaining,
        ..
    } = slow_relay_still_answering(two_inbox_invite(dir.path()).await).await;
    detached_database(dir.path())
        .execute_batch("DELETE FROM cgka_welcome_delivery_ledger;")
        .unwrap();
    runtime.take_welcome_delivery_changes();

    gate.add_permits(1);
    runtime
        .finish_welcome_publish_task(remaining.run().await)
        .await
        .unwrap();

    assert_eq!(
        inbox_target(&runtime, &welcome, SLOW_INBOX),
        (cgka_traits::TransportFanoutAttemptState::Accepted, 1)
    );
    assert_eq!(
        runtime.session().welcome_delivery_record(&welcome).unwrap(),
        None
    );
    assert!(runtime.take_welcome_delivery_changes().is_empty());
}

/// A mock sealer that embeds the requested PoW difficulty in the Welcome
/// payload so runtime PoW tests run instantaneously and deterministically.
struct PowRecordingSealer {
    seal_difficulties: Arc<std::sync::Mutex<Vec<u8>>>,
    rewrap_difficulties: Arc<std::sync::Mutex<Vec<u8>>>,
}

impl PowRecordingSealer {
    fn new() -> Self {
        Self {
            seal_difficulties: Arc::new(std::sync::Mutex::new(Vec::new())),
            rewrap_difficulties: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    fn tag_pow(mut msg: TransportMessage, difficulty: u8) -> TransportMessage {
        use sha2::{Digest, Sha256};

        msg.payload.push(difficulty);
        let mut hasher = Sha256::new();
        hasher.update(msg.id.as_slice());
        hasher.update([difficulty]);
        msg.id = MessageId::new(hasher.finalize().to_vec());
        msg.source = TransportSource("nostr".into());
        msg
    }
}

#[async_trait]
impl InboxSealer for PowRecordingSealer {
    async fn unseal(&self, msg: &TransportMessage) -> Result<PeeledMessage, PeelerError> {
        MockSealer.unseal(msg).await
    }

    async fn seal_welcome(
        &self,
        welcome: &OutboundWelcome,
    ) -> Result<TransportMessage, PeelerError> {
        self.seal_welcome_with_pow(welcome, 0).await
    }

    async fn seal_welcome_with_pow(
        &self,
        welcome: &OutboundWelcome,
        pow_difficulty: u8,
    ) -> Result<TransportMessage, PeelerError> {
        self.seal_welcome_for_pow(welcome, pow_difficulty)
            .await
            .map(|(msg, _)| msg)
    }

    async fn seal_welcome_for_pow(
        &self,
        welcome: &OutboundWelcome,
        pow_difficulty: u8,
    ) -> Result<(TransportMessage, Option<Vec<u8>>), PeelerError> {
        self.seal_difficulties.lock().unwrap().push(pow_difficulty);
        let base = MockSealer.seal_welcome(welcome).await?;
        let tagged = Self::tag_pow(base, pow_difficulty);
        Ok((tagged, Some(b"mock-seal".to_vec())))
    }

    async fn rewrap_welcome_with_pow(
        &self,
        message: &TransportMessage,
        rewrap_material: Option<&[u8]>,
        pow_difficulty: u8,
    ) -> Result<Option<TransportMessage>, PeelerError> {
        if rewrap_material.is_none() {
            return Ok(None);
        }
        self.rewrap_difficulties
            .lock()
            .unwrap()
            .push(pow_difficulty);
        Ok(Some(Self::tag_pow(message.clone(), pow_difficulty)))
    }

    fn message_pow_difficulty(&self, message: &TransportMessage) -> u8 {
        message.payload.last().copied().unwrap_or(0)
    }

    async fn seal_group_recovery(
        &self,
        message: &cgka_traits::GroupRecoveryMessage,
        recipient: &MemberId,
    ) -> Result<TransportMessage, PeelerError> {
        MockSealer.seal_group_recovery(message, recipient).await
    }

    fn sealed_welcome_len(&self, welcome: &OutboundWelcome) -> usize {
        MockSealer.sealed_welcome_len(welcome)
    }

    fn sealed_welcome_len_with_pow(&self, welcome: &OutboundWelcome, pow_difficulty: u8) -> usize {
        let base = MockSealer.sealed_welcome_len(welcome);
        if pow_difficulty == 0 { base } else { base + 38 }
    }
}

#[derive(Clone, Default)]
struct PowScriptAdapter {
    inner: Arc<PowScriptAdapterInner>,
}

#[derive(Default)]
struct PowScriptAdapterInner {
    /// Cached/advertised NIP-11 PoW difficulties per relay.
    cached_pow: std::sync::Mutex<std::collections::HashMap<TransportEndpoint, u8>>,
    /// Per-relay enforcement: `(required_bits, advertise_in_rejection)`.
    enforced_pow: std::sync::Mutex<std::collections::HashMap<TransportEndpoint, (u8, bool)>>,
    /// Optional per-relay `max_message_length` for preflight size checks.
    max_message_lengths: std::sync::Mutex<std::collections::HashMap<TransportEndpoint, usize>>,
    /// Non-PoW refusals per relay.
    other_refusal: std::sync::Mutex<
        std::collections::HashMap<TransportEndpoint, TransportEndpointRejectionCategory>,
    >,
    /// Unreachable endpoints.
    unreachable: std::sync::Mutex<std::collections::HashSet<TransportEndpoint>>,
    /// Recorded Welcome publish attempts: `(endpoint, pow_bits_sent)`.
    welcome_attempts: std::sync::Mutex<Vec<(TransportEndpoint, u8)>>,
    /// Accepted Welcome messages captured for unsealing assertions.
    accepted_welcomes: std::sync::Mutex<Vec<TransportMessage>>,
    /// Optional per-endpoint semaphore gate to hold a relay answer until released.
    endpoint_gates:
        std::sync::Mutex<std::collections::HashMap<TransportEndpoint, Arc<tokio::sync::Semaphore>>>,
    /// When set, inspect real NIP-13 difficulty via `NostrInboxSealer` instead
    /// of the mock payload suffix byte.
    real_sealer_for_pow_check: Option<Arc<transport_nostr_peeler::NostrInboxSealer>>,
}

struct PowScriptSizeLimits {
    limits: std::collections::HashMap<TransportEndpoint, usize>,
}

impl cgka_traits::EventSizeLimits for PowScriptSizeLimits {
    fn max_event_bytes(&self, endpoint: &TransportEndpoint) -> Option<usize> {
        self.limits.get(endpoint).copied()
    }
}

#[async_trait]
impl TransportAdapter for PowScriptAdapter {
    async fn activate_account(
        &self,
        _activation: TransportAccountActivation,
    ) -> Result<(), TransportAdapterError> {
        Ok(())
    }

    async fn deactivate_account(
        &self,
        _account_id: &MemberId,
    ) -> Result<(), TransportAdapterError> {
        Ok(())
    }

    async fn sync_account_groups(
        &self,
        _sync: TransportGroupSync,
    ) -> Result<(), TransportAdapterError> {
        Ok(())
    }

    async fn publish(
        &self,
        request: TransportPublishRequest,
    ) -> Result<TransportPublishReport, TransportAdapterError> {
        let is_welcome = matches!(request.message.envelope, TransportEnvelope::Welcome { .. });
        let sent_pow = if is_welcome {
            if let Some(sealer) = &self.inner.real_sealer_for_pow_check {
                sealer.message_pow_difficulty(&request.message)
            } else {
                request.message.payload.last().copied().unwrap_or(0)
            }
        } else {
            0
        };
        let mut accepted = Vec::new();
        let mut failed = Vec::new();
        for endpoint in request.target.endpoints() {
            let gate = self
                .inner
                .endpoint_gates
                .lock()
                .unwrap()
                .get(endpoint)
                .cloned();
            if let Some(gate) = gate {
                let _permit = gate.acquire().await.expect("endpoint gate semaphore open");
            }
            if is_welcome {
                self.inner
                    .welcome_attempts
                    .lock()
                    .unwrap()
                    .push((endpoint.clone(), sent_pow));
                if self.inner.unreachable.lock().unwrap().contains(endpoint) {
                    failed.push(TransportEndpointFailure {
                        endpoint: endpoint.clone(),
                        reason: "connect timed out".into(),
                        kind: TransportEndpointFailureKind::RetryableUnavailable,
                        rejection_category: None,
                        size_class: None,
                        required_pow_difficulty: None,
                        pre_send: true,
                    });
                    continue;
                }
                if let Some(&category) = self.inner.other_refusal.lock().unwrap().get(endpoint) {
                    failed.push(TransportEndpointFailure {
                        endpoint: endpoint.clone(),
                        reason: format!("relay rejected event ({})", category.as_str()),
                        kind: TransportEndpointFailureKind::TerminalRejected,
                        rejection_category: Some(category),
                        size_class: None,
                        required_pow_difficulty: None,
                        pre_send: false,
                    });
                    continue;
                }
                if let Some(&(required, state_in_error)) =
                    self.inner.enforced_pow.lock().unwrap().get(endpoint)
                    && sent_pow < required
                {
                    failed.push(TransportEndpointFailure {
                        endpoint: endpoint.clone(),
                        reason: "relay rejected event (pow)".into(),
                        kind: TransportEndpointFailureKind::TerminalRejected,
                        rejection_category: Some(TransportEndpointRejectionCategory::Pow),
                        size_class: None,
                        required_pow_difficulty: state_in_error.then_some(required),
                        pre_send: false,
                    });
                    continue;
                }
            }
            if is_welcome {
                self.inner
                    .accepted_welcomes
                    .lock()
                    .unwrap()
                    .push(request.message.clone());
            }
            accepted.push(TransportEndpointReceipt {
                endpoint: endpoint.clone(),
                accepted_at: None,
                ack_kind: None,
            });
        }
        Ok(TransportPublishReport {
            message_id: request.message.id,
            accepted,
            failed,
            required_acks: request.required_acks,
        })
    }

    async fn receive(&self) -> Result<Option<TransportDelivery>, TransportAdapterError> {
        Ok(None)
    }

    fn cached_relay_pow_difficulty(&self, endpoint: &TransportEndpoint) -> Option<u8> {
        self.inner.cached_pow.lock().unwrap().get(endpoint).copied()
    }

    fn note_relay_pow_difficulty(&self, endpoint: &TransportEndpoint, difficulty: u8) {
        self.inner
            .cached_pow
            .lock()
            .unwrap()
            .entry(endpoint.clone())
            .and_modify(|existing| *existing = (*existing).max(difficulty))
            .or_insert(difficulty);
    }

    fn event_size_limits(&self) -> Arc<dyn cgka_traits::EventSizeLimits> {
        Arc::new(PowScriptSizeLimits {
            limits: self.inner.max_message_lengths.lock().unwrap().clone(),
        })
    }
}

fn pow_sealer(
    keys: &nostr::prelude::Keys,
    wall: Arc<TestWallClock>,
) -> Arc<transport_nostr_peeler::NostrInboxSealer> {
    Arc::new(transport_nostr_peeler::NostrInboxSealer::new(
        Arc::new(keys.clone()),
        wall,
    ))
}

fn pow_session(
    path: &std::path::Path,
    key: &SqlCipherKey,
    keys: nostr::prelude::Keys,
    sealer: Arc<dyn InboxSealer>,
) -> AccountDeviceSession {
    let identity = keys.public_key().to_bytes().to_vec();
    pow_session_with_identity(path, key, identity, keys, sealer)
}

fn pow_session_with_identity(
    path: &std::path::Path,
    key: &SqlCipherKey,
    identity: Vec<u8>,
    keys: nostr::prelude::Keys,
    sealer: Arc<dyn InboxSealer>,
) -> AccountDeviceSession {
    let mut components = default_group_components();
    components.insert(cgka_traits::app_components::NOSTR_ROUTING_COMPONENT_ID);
    AccountDeviceSession::open(
        SessionConfig::new(
            path,
            duplicate_test_key(key),
            identity,
            Box::new(MockPeeler),
            sealer,
        )
        .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner { keys }))
        .protocol_profile(ProtocolProfile::Current)
        .feature_registry(FeatureRegistry::new())
        .supported_app_components(components),
    )
    .unwrap()
}

fn pow_routing(carol: MemberId, inboxes: Vec<TransportEndpoint>) -> StaticTransportRouting {
    StaticTransportRouting::new(vec![TransportEndpoint("wss://alice-inbox.example/".into())])
        .with_inbox_route(carol, inboxes)
}

async fn invite_carol_with_pow_fixture(
    dir: &std::path::Path,
    adapter: PowScriptAdapter,
    carol_inboxes: Vec<TransportEndpoint>,
) -> (PowRuntime, Arc<PowRecordingSealer>, GroupId, MemberId) {
    let key = raw_test_key("pow welcome delivery key");
    let sealer = Arc::new(PowRecordingSealer::new());
    let mut alice_session = AccountDeviceSession::open(
        mock_session_config(dir.join("alice.sqlite"), &key, b"pow-alice", sealer.clone())
            .legacy_compatibility_profile()
            .feature_registry(FeatureRegistry::new())
            .supported_app_components(default_group_components()),
    )
    .unwrap();
    let mut bob = nostr_welcome_session(dir.join("bob.sqlite"), &key, b"pow-bob");
    let mut carol = nostr_welcome_session(dir.join("carol.sqlite"), &key, b"pow-carol");
    let carol_id = carol.self_id();
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let carol_kp = carol.fresh_key_package().await.unwrap();

    let group_id = confirmed_fanout_group(&mut alice_session, "pow group", vec![bob_kp]).await;
    let routing = welcome_group_route(&group_id).with_inbox_route(carol_id.clone(), carol_inboxes);

    let wall = Arc::new(TestWallClock::new(300_000));
    let mut runtime = fanout_runtime(alice_session, adapter, routing, wall);
    runtime
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![carol_kp],
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    (runtime, sealer, group_id, carol_id)
}

/// When NIP-11 pre-check already cached `min_pow_difficulty: 16`, the Welcome
/// is sealed with PoW 16 on the first pass with zero retries.
#[tokio::test]
async fn welcome_pow_precheck_seals_with_cached_difficulty_on_first_pass() {
    let dir = relaxed_storage_dir().unwrap();
    let inbox = TransportEndpoint("wss://messaging.coracle.social/".into());
    let adapter = PowScriptAdapter::default();
    adapter.inner.cached_pow.lock().unwrap().insert(inbox.clone(), 16);
    adapter.require_pow(inbox.clone(), 16);

    let (runtime, sealer, group_id, carol_id) =
        invite_carol_with_pow_fixture(dir.path(), adapter.clone(), vec![inbox.clone()]).await;

    let outcomes = runtime
        .welcome_delivery_outcomes(Some(&group_id), Some(&carol_id))
        .unwrap();
    assert_eq!(outcomes[0][0].state, WelcomeDeliveryState::RelayAccepted);
    assert_eq!(
        *sealer.rewrap_difficulties.lock().unwrap(),
        Vec::<u8>::new(),
        "pre-checked PoW needs no reactive re-wrap"
    );
    assert_eq!(
        *adapter.inner.welcome_attempts.lock().unwrap(),
        vec![(inbox, 16)]
    );
}

/// A relay that does not advertise `min_pow_difficulty` in NIP-11 but refuses
/// with an explicit `pow:` bit count triggers one reactive re-wrap + retry in
/// the same pass, delivers the Welcome, and caches the learned difficulty.
#[tokio::test]
async fn welcome_pow_reactive_retry_uses_explicit_difficulty_and_caches_it() {
    let dir = relaxed_storage_dir().unwrap();
    let inbox = TransportEndpoint("wss://canoe.coracle.social/".into());
    let adapter = PowScriptAdapter::default();
    adapter.require_pow(inbox.clone(), 18);

    let (runtime, sealer, group_id, carol_id) =
        invite_carol_with_pow_fixture(dir.path(), adapter.clone(), vec![inbox.clone()]).await;

    let outcomes = runtime
        .welcome_delivery_outcomes(Some(&group_id), Some(&carol_id))
        .unwrap();
    assert_eq!(outcomes[0][0].state, WelcomeDeliveryState::RelayAccepted);
    assert_eq!(*sealer.rewrap_difficulties.lock().unwrap(), vec![18]);
    assert_eq!(adapter.cached_relay_pow_difficulty(&inbox), Some(18));
    let carol_attempts: Vec<u8> = adapter
        .inner
        .welcome_attempts
        .lock()
        .unwrap()
        .iter()
        .filter(|(ep, _)| ep == &inbox)
        .map(|(_, pow)| *pow)
        .collect();
    assert_eq!(carol_attempts, vec![0, 18]);
}

/// A relay that refuses with `pow:` without naming a difficulty climbs the
/// bounded ladder (16 -> 20) and succeeds once the threshold is met.
#[tokio::test]
async fn welcome_pow_reactive_retry_climbs_ladder_when_relay_omits_difficulty() {
    let dir = relaxed_storage_dir().unwrap();
    let inbox = TransportEndpoint("wss://silent-pow.example/".into());
    let adapter = PowScriptAdapter::default();
    adapter.require_unadvertised_pow(inbox.clone(), 20);

    let (runtime, sealer, group_id, carol_id) =
        invite_carol_with_pow_fixture(dir.path(), adapter.clone(), vec![inbox.clone()]).await;

    let outcomes = runtime
        .welcome_delivery_outcomes(Some(&group_id), Some(&carol_id))
        .unwrap();
    assert_eq!(outcomes[0][0].state, WelcomeDeliveryState::RelayAccepted);
    assert_eq!(*sealer.rewrap_difficulties.lock().unwrap(), vec![16, 20]);
    assert_eq!(adapter.cached_relay_pow_difficulty(&inbox), Some(20));
}

/// When every inbox relay demands proof of work above MDK's safety cap (e.g.
/// 30 bits), MDK does not waste CPU mining and reports
/// `WelcomeDeliveryProblem::ProofOfWorkRequired`.
#[tokio::test]
async fn welcome_pow_above_cap_reports_proof_of_work_required_without_mining() {
    let dir = relaxed_storage_dir().unwrap();
    let inbox_a = TransportEndpoint("wss://pow30-a.example/".into());
    let inbox_b = TransportEndpoint("wss://pow30-b.example/".into());
    let adapter = PowScriptAdapter::default();
    adapter.require_pow(inbox_a.clone(), 30);
    adapter.require_pow(inbox_b.clone(), 30);

    let (runtime, sealer, group_id, carol_id) = invite_carol_with_pow_fixture(
        dir.path(),
        adapter.clone(),
        vec![inbox_a.clone(), inbox_b.clone()],
    )
    .await;

    let outcomes = runtime
        .welcome_delivery_outcomes(Some(&group_id), Some(&carol_id))
        .unwrap();
    assert_eq!(
        outcomes[0][0].state,
        WelcomeDeliveryState::Sending {
            last_problem: Some(WelcomeDeliveryProblem::ProofOfWorkRequired)
        }
    );
    assert_eq!(
        outcomes[0][0].record.relays,
        WelcomeRelayCounts {
            total: 2,
            refused: 2,
            ..WelcomeRelayCounts::default()
        }
    );
    assert!(
        sealer.rewrap_difficulties.lock().unwrap().is_empty(),
        "must not attempt mining above cap"
    );
}

/// Mixed refusals (`Pow` + `Blocked`) report `RefusedByRelays`, while `Pow` +
/// unreachable reports `Mixed`.
#[tokio::test]
async fn welcome_pow_mixed_with_other_failures_preserves_problem_classification() {
    let dir = relaxed_storage_dir().unwrap();
    let pow_inbox = TransportEndpoint("wss://pow30.example/".into());
    let blocked_inbox = TransportEndpoint("wss://blocked.example/".into());
    let adapter = PowScriptAdapter::default();
    adapter.require_pow(pow_inbox.clone(), 30);
    adapter.inner.other_refusal.lock().unwrap().insert(
        blocked_inbox.clone(),
        TransportEndpointRejectionCategory::Blocked,
    );

    let (runtime, _, group_id, carol_id) =
        invite_carol_with_pow_fixture(dir.path(), adapter, vec![pow_inbox.clone(), blocked_inbox])
            .await;
    let outcomes = runtime
        .welcome_delivery_outcomes(Some(&group_id), Some(&carol_id))
        .unwrap();
    assert_eq!(
        outcomes[0][0].state,
        WelcomeDeliveryState::Sending {
            last_problem: Some(WelcomeDeliveryProblem::RefusedByRelays)
        }
    );

    let dir2 = relaxed_storage_dir().unwrap();
    let unreachable_inbox = TransportEndpoint("wss://down.example/".into());
    let adapter2 = PowScriptAdapter::default();
    adapter2.require_pow(pow_inbox.clone(), 30);
    adapter2.mark_unreachable(unreachable_inbox.clone());

    let (runtime2, _, group_id2, carol_id2) =
        invite_carol_with_pow_fixture(dir2.path(), adapter2, vec![pow_inbox, unreachable_inbox])
            .await;
    let outcomes2 = runtime2
        .welcome_delivery_outcomes(Some(&group_id2), Some(&carol_id2))
        .unwrap();
    assert_eq!(
        outcomes2[0][0].state,
        WelcomeDeliveryState::Sending {
            last_problem: Some(WelcomeDeliveryProblem::Mixed)
        }
    );
}

/// A relay that returns `pow:` with no bit count and still rejects at MDK's
/// maximum cap (22 bits) is remembered as exceeding the cap so subsequent
/// retries do not re-mine 16 -> 20 -> 22 on every backoff wake.
#[tokio::test]
async fn welcome_pow_silent_relay_above_cap_remembers_cap_exceeded() {
    let dir = relaxed_storage_dir().unwrap();
    let inbox = TransportEndpoint("wss://silent-pow30.example/".into());
    let adapter = PowScriptAdapter::default();
    adapter.require_unadvertised_pow(inbox.clone(), 30);

    let (runtime, sealer, group_id, carol_id) =
        invite_carol_with_pow_fixture(dir.path(), adapter.clone(), vec![inbox.clone()]).await;

    let outcomes = runtime
        .welcome_delivery_outcomes(Some(&group_id), Some(&carol_id))
        .unwrap();
    assert_eq!(
        outcomes[0][0].state,
        WelcomeDeliveryState::Sending {
            last_problem: Some(WelcomeDeliveryProblem::ProofOfWorkRequired)
        }
    );
    assert_eq!(
        *sealer.rewrap_difficulties.lock().unwrap(),
        vec![16, 20, 22]
    );
    assert!(
        adapter
            .cached_relay_pow_difficulty(&inbox)
            .is_some_and(|d| d > 22),
        "silent cap-exceeding relay must be cached above cap"
    );
}

/// Real `NostrInboxSealer` + SQLite restart test: a Welcome sealed at PoW 0
/// while the recipient's inbox relay is offline keeps its persisted kind-13
/// re-wrap material across a full runtime/sealer restart (no in-memory cache),
/// reactively mines a real >= 16-bit NIP-13 gift wrap on a silent `pow:`
/// refusal after restart, unseals cleanly for the recipient, and persists
/// `fanout.pow_message` so subsequent passes send the mined wrap directly.
#[tokio::test]
async fn welcome_pow_real_nostr_sealer_survives_restart_and_persists_mined_wrap() {
    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("pow real sealer restart key");
    let alice_db = dir.path().join("alice.sqlite");
    let alice_keys = deterministic_nostr_keys(b"pow-real-alice");
    let carol_keys = deterministic_nostr_keys(b"pow-real-carol");
    let inbox_a = TransportEndpoint("wss://real-silent-pow16-a.example/".into());
    let inbox_b = TransportEndpoint("wss://real-silent-pow16-b.example/".into());
    let carol_sealer = pow_sealer(&carol_keys, Arc::new(TestWallClock::new(1_700_000_000)));
    let mut carol = pow_session(
        &dir.path().join("carol.sqlite"),
        &key,
        carol_keys.clone(),
        carol_sealer,
    );
    let carol_id = carol.self_id();
    let carol_kp = sourced_key_package(&mut carol, 0x71).await;

    // Pass 1: Alice creates a founding group while both of Carol's inbox relays
    // are unreachable, so the Welcome is sealed at PoW 0 and stored durably.
    let wall = Arc::new(TestWallClock::new(1_700_000_000));
    let sealer1 = pow_sealer(&alice_keys, wall.clone());
    let adapter1 = PowScriptAdapter::with_real_sealer(sealer1.clone());
    adapter1.mark_unreachable(inbox_a.clone());
    adapter1.mark_unreachable(inbox_b.clone());

    let routing =
        pow_routing(carol_id.clone(), vec![inbox_a.clone(), inbox_b.clone()]).required_acks(2);

    let alice_session1 = pow_session(&alice_db, &key, alice_keys.clone(), sealer1.clone());
    let mut runtime1 = fanout_runtime(
        alice_session1,
        adapter1.clone(),
        routing.clone(),
        wall.clone(),
    );
    let (group_id, founding_welcomes) =
        prepare_pow_welcomes(&mut runtime1, "real pow restart", carol_kp).await;
    assert_eq!(founding_welcomes.len(), 1);
    let welcome_id = founding_welcomes[0].id.clone();
    assert_eq!(sealer1.message_pow_difficulty(&founding_welcomes[0]), 0);
    runtime1
        .publish_welcome_messages_with_audit_context(
            founding_welcomes,
            Some(group_id.clone()),
            marmot_forensics::AuditEventContext::default(),
        )
        .await
        .unwrap();
    // Simulate a full app restart: drop runtime, session, and sealer completely.
    drop(runtime1);
    drop(sealer1);

    // Pass 2 (after restart): brand-new NostrInboxSealer with zero in-memory
    // cache. inbox_a now demands silent 16-bit PoW; inbox_b stays unreachable.
    wall.set(wall.now().0 + 600);
    let sealer2 = pow_sealer(&alice_keys, wall.clone());
    let adapter2 = PowScriptAdapter::with_real_sealer(sealer2.clone());
    adapter2.require_unadvertised_pow(inbox_a.clone(), 16);
    adapter2.mark_unreachable(inbox_b.clone());

    let alice_session2 = pow_session(&alice_db, &key, alice_keys.clone(), sealer2.clone());
    let mut runtime2 = fanout_runtime(
        alice_session2,
        adapter2.clone(),
        routing.clone(),
        wall.clone(),
    );
    runtime2.run_due_maintenance().await.unwrap();

    // inbox_a must have accepted the reactively mined >= 16-bit Welcome,
    // Carol must unseal it cleanly, and fanout.pow_message must be persisted.
    let accepted_a = adapter2.inner.accepted_welcomes.lock().unwrap().clone();
    assert_eq!(accepted_a.len(), 1);
    assert!(sealer2.message_pow_difficulty(&accepted_a[0]) >= 16);
    let carol_sealer =
        transport_nostr_peeler::NostrInboxSealer::new(Arc::new(carol_keys.clone()), wall.clone());
    let peeled = carol_sealer.unseal(&accepted_a[0]).await.unwrap();
    assert!(matches!(
        peeled.content,
        cgka_traits::ingest::PeeledContent::Welcome { .. }
    ));
    let saved_fanout = runtime2
        .session()
        .transport_fanout(&welcome_id)
        .unwrap()
        .expect("fanout still owes inbox_b");
    assert!(
        saved_fanout
            .pow_message
            .as_ref()
            .is_some_and(|msg| sealer2.message_pow_difficulty(msg) >= 16),
        "mined PoW wrap must be persisted on DurableTransportFanout::pow_message"
    );
    drop(runtime2);
    drop(sealer2);

    // Pass 3 (second restart): inbox_b comes online and also requires 16-bit PoW.
    // Because fanout.pow_message was persisted, inbox_b receives the >= 16-bit
    // event on its very first attempt without sending a 0-bit probe or re-mining.
    wall.set(wall.now().0 + 600);
    let sealer3 = pow_sealer(&alice_keys, wall.clone());
    let adapter3 = PowScriptAdapter::with_real_sealer(sealer3.clone());
    adapter3.require_unadvertised_pow(inbox_b.clone(), 16);
    let alice_session3 = pow_session(&alice_db, &key, alice_keys, sealer3);
    let mut runtime3 = fanout_runtime(alice_session3, adapter3.clone(), routing, wall);
    runtime3.run_due_maintenance().await.unwrap();

    let attempts3 = adapter3.inner.welcome_attempts.lock().unwrap().clone();
    assert_eq!(
        attempts3.len(),
        1,
        "inbox_b must accept persisted pow_message on attempt 1"
    );
    assert_eq!(attempts3[0].0, inbox_b);
    assert!(attempts3[0].1 >= 16);
    let outcomes = runtime3
        .welcome_delivery_outcomes(Some(&group_id), Some(&carol_id))
        .unwrap();
    assert_eq!(outcomes[0][0].state, WelcomeDeliveryState::RelayAccepted);
}

/// Pausable sealer for testing withdrawal and deadline-expiry admission while
/// a reactive PoW mining step is awaiting.
struct PausablePowSealer {
    inner: PowRecordingSealer,
    entered_rewrap: Arc<tokio::sync::Notify>,
    release_rewrap: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl cgka_traits::peeler::InboxSealer for PausablePowSealer {
    async fn unseal(&self, msg: &TransportMessage) -> Result<PeeledMessage, PeelerError> {
        self.inner.unseal(msg).await
    }

    async fn seal_welcome(
        &self,
        welcome: &OutboundWelcome,
    ) -> Result<TransportMessage, PeelerError> {
        self.inner.seal_welcome(welcome).await
    }

    async fn seal_welcome_for_pow(
        &self,
        welcome: &OutboundWelcome,
        pow_difficulty: u8,
    ) -> Result<(TransportMessage, Option<Vec<u8>>), PeelerError> {
        self.inner
            .seal_welcome_for_pow(welcome, pow_difficulty)
            .await
    }

    async fn rewrap_welcome_with_pow(
        &self,
        message: &TransportMessage,
        rewrap_material: Option<&[u8]>,
        pow_difficulty: u8,
    ) -> Result<Option<TransportMessage>, PeelerError> {
        self.entered_rewrap.notify_one();
        self.release_rewrap.notified().await;
        self.inner
            .rewrap_welcome_with_pow(message, rewrap_material, pow_difficulty)
            .await
    }

    fn message_pow_difficulty(&self, message: &TransportMessage) -> u8 {
        self.inner.message_pow_difficulty(message)
    }

    async fn seal_group_recovery(
        &self,
        message: &cgka_traits::GroupRecoveryMessage,
        recipient: &MemberId,
    ) -> Result<TransportMessage, PeelerError> {
        self.inner.seal_group_recovery(message, recipient).await
    }

    fn sealed_welcome_len(&self, welcome: &OutboundWelcome) -> usize {
        self.inner.sealed_welcome_len(welcome)
    }
}

/// If a Welcome is withdrawn or passes its delivery deadline while reactive
/// PoW mining is paused, the reactive retry must NOT start a second publish.
#[tokio::test]
async fn welcome_pow_retry_stops_when_withdrawn_or_expired_during_mining() {
    for expire_instead_of_withdraw in [false, true] {
        let dir = relaxed_storage_dir().unwrap();
        let key = raw_test_key("pow admission gate key");
        let inbox = TransportEndpoint("wss://pow16-admission.example/".into());
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let sealer = Arc::new(PausablePowSealer {
            inner: PowRecordingSealer::new(),
            entered_rewrap: entered.clone(),
            release_rewrap: release.clone(),
        });
        let adapter = PowScriptAdapter::default();
        adapter.require_pow(inbox.clone(), 16);

        let mut carol = pow_session_with_identity(
            &dir.path().join("carol.sqlite"),
            &key,
            pad32(b"adm-carol"),
            deterministic_nostr_keys(b"adm-carol"),
            Arc::new(NostrWelcomeSealer),
        );
        let carol_id = carol.self_id();
        let carol_kp = sourced_key_package(&mut carol, 0x72).await;

        let wall = Arc::new(TestWallClock::new(1_700_000_000));
        let alice_session = pow_session_with_identity(
            &dir.path().join("alice.sqlite"),
            &key,
            pad32(b"adm-alice"),
            deterministic_nostr_keys(b"adm-alice"),
            sealer,
        );
        let routing = pow_routing(carol_id, vec![inbox.clone()]);
        let mut runtime = fanout_runtime(alice_session, adapter.clone(), routing, wall.clone());
        runtime.set_detached_welcome_waves(true);

        let welcome_id =
            publish_pow_welcome(&mut runtime, "pow admission", carol_kp).await;
        let tasks = runtime.take_prepared_welcome_tasks();
        assert_eq!(tasks.len(), 1);
        let task = tasks.into_iter().next().unwrap();

        let runner = tokio::spawn(async move { task.run().await });
        entered.notified().await;

        if expire_instead_of_withdraw {
            // Advance past the Welcome's exact delivery deadline while mining is paused.
            let deliver_until = runtime
                .session()
                .sent_welcome_deliver_until(&welcome_id)
                .unwrap()
                .expect("founding Welcome has a delivery deadline");
            wall.set(deliver_until.0);
        } else {
            // Withdraw the Welcome while mining is paused (updates detached_welcome_holds).
            runtime
                .withdraw_welcome(&welcome_id)
                .expect("withdraw welcome during paused mining");
        }
        release.notify_one();
        let completed = runner.await.unwrap();
        let _ = runtime.finish_welcome_publish_task(completed).await;

        assert_eq!(
            adapter.inner.welcome_attempts.lock().unwrap().len(),
            1,
            "expired={expire_instead_of_withdraw}: reactive retry must never publish after withdrawal or expiry"
        );
    }
}

/// Founding size preflight must account for the NIP-13 `nonce` tag overhead so
/// a Welcome that fits at PoW 0 but exceeds the inbox relay's limit with PoW
/// refuses the create cleanly before committing any group state. So does the
/// Welcome of a device link's group.
#[tokio::test]
async fn welcome_pow_founding_preflight_accounts_for_pow_tag_overhead() {
    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("pow preflight size key");
    let alice_keys = deterministic_nostr_keys(b"preflight-alice");
    let carol_keys = deterministic_nostr_keys(b"preflight-carol");
    let inbox = TransportEndpoint("wss://tight-limit-pow.example/".into());
    let carol_sealer = pow_sealer(&carol_keys, Arc::new(TestWallClock::new(1_700_000_000)));
    let mut carol = pow_session(
        &dir.path().join("carol.sqlite"),
        &key,
        carol_keys,
        carol_sealer,
    );
    let carol_id = carol.self_id();
    let carol_kp_measure = sourced_key_package(&mut carol, 0x73).await;
    let carol_kp_pow = sourced_key_package(&mut carol, 0x74).await;

    let wall = Arc::new(TestWallClock::new(1_700_000_000));
    let sealer = pow_sealer(&alice_keys, wall.clone());
    let adapter = PowScriptAdapter::default();
    let routing = pow_routing(carol_id.clone(), vec![inbox.clone()]);

    let alice_session = pow_session(
        &dir.path().join("alice.sqlite"),
        &key,
        alice_keys,
        sealer.clone(),
    );
    let mut runtime = fanout_runtime(alice_session, adapter.clone(), routing, wall);

    // Measure the exact 0-bit sealed Welcome length for this founding create.
    let measured = runtime
        .measure_founding_inline_welcomes(
            &pow_founding_request("pow boundary", carol_kp_measure),
            &CreateGroupOptions::default(),
        )
        .unwrap();
    let base_len = sealer.sealed_welcome_len(&measured.welcomes[0]);
    let pow_len = sealer.sealed_welcome_len_with_pow(&measured.welcomes[0], 16);
    assert!(pow_len > base_len);

    // Set the inbox relay's max_message_length to exactly `base_len`:
    // ordinary PoW 0 fits, but PoW 16 exceeds it and must refuse preflight.
    adapter
        .inner
        .max_message_lengths
        .lock()
        .unwrap()
        .insert(inbox.clone(), base_len);
    adapter.inner.cached_pow.lock().unwrap().insert(inbox, 16);

    let device_link = under_id(GroupId::new(vec![0xd5; 16]), None, Timestamp(1_700_000_600));
    for options in [CreateGroupOptions::default(), device_link] {
        let err = runtime
            .prepare_create_group(
                pow_founding_request("pow boundary", carol_kp_pow.clone()),
                options,
                marmot_forensics::AuditEventContext::default(),
            )
            .await
            .expect_err("founding create must fail preflight when PoW overhead crosses relay limit");
        assert!(
            matches!(
                err,
                marmot_session::AccountError::Session(marmot_session::SessionError::Engine(
                    cgka_traits::EngineError::EventTooLarge { .. }
                ))
            ),
            "expected EventTooLarge, got {err:?}"
        );
        assert!(
            runtime.session().live_group_ids().unwrap().is_empty(),
            "preflight refusal must write no group state"
        );
    }
}

/// Sender v5 Welcome audit must correlate with the recipient on the actual
/// published outer event id: a reactive PoW retry records Attempt 1's `pow`
/// refusal under the canonical outer event id and emits a fresh
/// `(welcome_publish_started, welcome_publish_finished)` pair with the mined
/// outer event id under the same `op_id`; after restart, sending the persisted
/// `fanout.pow_message` records the mined outer event id directly.
#[tokio::test]
async fn welcome_pow_v5_audit_records_actual_published_outer_event_ref() {
    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("pow v5 audit correlation key");
    let alice_db = dir.path().join("alice.sqlite");
    let audit1_path = dir.path().join("audit-pass1.jsonl");
    let audit2_path = dir.path().join("audit-pass2.jsonl");
    let alice_keys = deterministic_nostr_keys(b"pow-v5-alice");
    let carol_keys = deterministic_nostr_keys(b"pow-v5-carol");
    let inbox_a = TransportEndpoint("wss://pow-v5-a.example/".into());
    let inbox_b = TransportEndpoint("wss://pow-v5-b.example/".into());
    let wall = Arc::new(TestWallClock::new(1_700_000_000));
    let carol_sealer = pow_sealer(&carol_keys, wall.clone());
    let mut carol = pow_session(
        &dir.path().join("carol.sqlite"),
        &key,
        carol_keys,
        carol_sealer,
    );
    let carol_id = carol.self_id();
    let carol_kp = sourced_key_package(&mut carol, 0x75).await;

    let routing = pow_routing(carol_id.clone(), vec![inbox_a.clone(), inbox_b.clone()]);

    // Pass 1: inbox_a demands 16-bit PoW, inbox_b is unreachable.
    let sealer1 = pow_sealer(&alice_keys, wall.clone());
    let adapter1 = PowScriptAdapter::with_real_sealer(sealer1.clone());
    adapter1.require_pow(inbox_a.clone(), 16);
    adapter1.mark_unreachable(inbox_b.clone());

    let alice_session1 = pow_session(&alice_db, &key, alice_keys.clone(), sealer1.clone());
    let mut runtime1 = fanout_runtime(
        alice_session1,
        adapter1.clone(),
        routing.clone(),
        wall.clone(),
    );
    runtime1
        .audit_recorder()
        .swap(v5_audit_recorder(&audit1_path));

    let canonical_id = publish_pow_welcome(&mut runtime1, "pow v5 audit", carol_kp).await;
    drop(runtime1);

    let accepted_a = adapter1.inner.accepted_welcomes.lock().unwrap().clone();
    assert_eq!(accepted_a.len(), 1);
    let mined_id = accepted_a[0].id.clone();
    assert_ne!(
        mined_id, canonical_id,
        "mined PoW event has a new outer event id"
    );
    assert!(sealer1.message_pow_difficulty(&accepted_a[0]) >= 16);

    let canonical_ref = marmot_forensics::v5::NostrEventRef::from_validated_event_id(
        canonical_id.as_slice().try_into().unwrap(),
    );
    let mined_ref = marmot_forensics::v5::NostrEventRef::from_validated_event_id(
        mined_id.as_slice().try_into().unwrap(),
    );
    let inbox_a_ref = marmot_forensics::v5::EndpointRef::from_normalized_url(&inbox_a.0).unwrap();
    let inbox_b_ref = marmot_forensics::v5::EndpointRef::from_normalized_url(&inbox_b.0).unwrap();

    // Every row in Pass 1 must strictly validate as v5.
    let rows1 = v5_audit_rows(&audit1_path);
    let prepared = rows1
        .iter()
        .find(|row| row["event"]["type"] == "welcome_prepared")
        .expect("welcome_prepared recorded");
    let canonical_op_id = prepared["event"]["op_id"]
        .as_str()
        .expect("op_id string")
        .to_owned();
    assert_eq!(prepared["event"]["outer_event_ref"], canonical_ref.as_str());

    let started1: Vec<_> = rows1
        .iter()
        .filter(|row| row["event"]["type"] == "welcome_publish_started")
        .collect();
    let finished1: Vec<_> = rows1
        .iter()
        .filter(|row| row["event"]["type"] == "welcome_publish_finished")
        .collect();
    assert_eq!(
        started1.len(),
        2,
        "expected Attempt 1 (canonical) + reactive PoW retry (mined): {started1:?}"
    );
    assert_eq!(
        finished1.len(),
        2,
        "expected two finished rows: {finished1:?}"
    );

    // Attempt 1 row: canonical outer_event_ref, truthfully reports inbox_a `pow` refusal.
    assert_eq!(started1[0]["event"]["op_id"], canonical_op_id);
    assert_eq!(
        started1[0]["event"]["outer_event_ref"],
        canonical_ref.as_str()
    );
    assert_eq!(
        finished1[0]["event"]["attempt_id"],
        started1[0]["event"]["attempt_id"]
    );
    assert_eq!(
        finished1[0]["event"]["outer_event_ref"],
        canonical_ref.as_str()
    );
    let a1_inbox_a = finished1[0]["event"]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|res| res["endpoint_ref"] == inbox_a_ref.as_str())
        .expect("Attempt 1 includes inbox_a");
    assert_eq!(a1_inbox_a["status"], "failed", "{a1_inbox_a}");
    assert_eq!(
        a1_inbox_a["rejection_category"], "pow",
        "Attempt 1 must record pow refusal on canonical event, not false ack: {a1_inbox_a}"
    );

    // Reactive retry row: same canonical op_id, mined outer_event_ref matching recipient's event.
    assert_eq!(started1[1]["event"]["op_id"], canonical_op_id);
    assert_eq!(started1[1]["event"]["outer_event_ref"], mined_ref.as_str());
    assert_eq!(
        finished1[1]["event"]["attempt_id"],
        started1[1]["event"]["attempt_id"]
    );
    assert_eq!(finished1[1]["event"]["outer_event_ref"], mined_ref.as_str());
    assert_eq!(finished1[1]["event"]["policy"], "met");
    assert_eq!(finished1[1]["event"]["retained_state"], "completed");
    let r1_inbox_a = finished1[1]["event"]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|res| res["endpoint_ref"] == inbox_a_ref.as_str())
        .expect("retry includes inbox_a");
    assert_eq!(r1_inbox_a["status"], "acknowledged", "{r1_inbox_a}");

    // Pass 2 (after restart): inbox_b comes online and receives the persisted pow_message.
    wall.set(wall.now().0 + 600);
    let sealer2 = pow_sealer(&alice_keys, wall.clone());
    let adapter2 = PowScriptAdapter::with_real_sealer(sealer2.clone());
    adapter2.require_unadvertised_pow(inbox_b.clone(), 16);
    let alice_session2 = pow_session(&alice_db, &key, alice_keys, sealer2);
    let mut runtime2 = fanout_runtime(alice_session2, adapter2, routing, wall);
    runtime2
        .audit_recorder()
        .swap(v5_audit_recorder(&audit2_path));
    runtime2.run_due_maintenance().await.unwrap();
    drop(runtime2);

    let rows2 = v5_audit_rows(&audit2_path);
    let started2: Vec<_> = rows2
        .iter()
        .filter(|row| row["event"]["type"] == "welcome_publish_started")
        .collect();
    let finished2: Vec<_> = rows2
        .iter()
        .filter(|row| row["event"]["type"] == "welcome_publish_finished")
        .collect();
    assert_eq!(started2.len(), 1, "{started2:?}");
    assert_eq!(finished2.len(), 1, "{finished2:?}");
    assert_eq!(started2[0]["event"]["op_id"], canonical_op_id);
    assert_eq!(
        started2[0]["event"]["outer_event_ref"],
        mined_ref.as_str(),
        "post-restart pass sending fanout.pow_message must log mined outer_event_ref"
    );
    assert_eq!(finished2[0]["event"]["outer_event_ref"], mined_ref.as_str());
    let r2_inbox_b = finished2[0]["event"]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|res| res["endpoint_ref"] == inbox_b_ref.as_str())
        .expect("Pass 2 includes inbox_b");
    assert_eq!(r2_inbox_b["status"], "acknowledged", "{r2_inbox_b}");
}

/// When a detached Welcome wave's Pass 1 meets `required_acks` on a fast relay
/// and a slower relay later mines a PoW wrap inside `RemainingPass`,
/// `finish_remaining_pass` must persist `fanout.pow_message` and emit truthful
/// v5 outer_event_ref rows for the remaining pass's reactive retry.
#[tokio::test]
async fn welcome_pow_remaining_pass_persists_mined_wrap() {
    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("pow remaining pass key");
    let audit_path = dir.path().join("audit-remaining.jsonl");
    let alice_keys = deterministic_nostr_keys(b"pow-rem-alice");
    let carol_keys = deterministic_nostr_keys(b"pow-rem-carol");
    let inbox_fast = TransportEndpoint("wss://pow-rem-fast.example/".into());
    let inbox_slow_pow = TransportEndpoint("wss://pow-rem-slow.example/".into());
    let inbox_offline = TransportEndpoint("wss://pow-rem-offline.example/".into());
    let wall = Arc::new(TestWallClock::new(1_700_000_000));
    let carol_sealer = pow_sealer(&carol_keys, wall.clone());
    let mut carol = pow_session(
        &dir.path().join("carol.sqlite"),
        &key,
        carol_keys,
        carol_sealer,
    );
    let carol_id = carol.self_id();
    let carol_kp = sourced_key_package(&mut carol, 0x76).await;

    let sealer = pow_sealer(&alice_keys, wall.clone());
    let slow_gate = Arc::new(tokio::sync::Semaphore::new(0));
    let adapter = PowScriptAdapter::with_real_sealer(sealer.clone());
    adapter
        .inner
        .endpoint_gates
        .lock()
        .unwrap()
        .insert(inbox_slow_pow.clone(), slow_gate.clone());
    adapter.require_pow(inbox_slow_pow.clone(), 16);
    adapter.mark_unreachable(inbox_offline.clone());

    let routing = pow_routing(
        carol_id,
        vec![
            inbox_fast.clone(),
            inbox_slow_pow.clone(),
            inbox_offline.clone(),
        ],
    );

    let alice_session = pow_session(
        &dir.path().join("alice.sqlite"),
        &key,
        alice_keys,
        sealer.clone(),
    );
    let mut runtime = fanout_runtime(alice_session, adapter.clone(), routing, wall);
    runtime
        .audit_recorder()
        .swap(v5_audit_recorder(&audit_path));
    runtime.set_detached_welcome_waves(true);

    let canonical_id = publish_pow_welcome(&mut runtime, "pow remaining", carol_kp).await;
    let task = runtime
        .take_prepared_welcome_tasks()
        .into_iter()
        .next()
        .expect("one detached Welcome wave");

    // Pass 1 meets required_acks on inbox_fast while inbox_slow_pow is still gated.
    let mut completed = task.run().await;
    let remaining = completed
        .take_remaining()
        .expect("inbox_slow_pow must remain in RemainingPass");
    runtime
        .finish_welcome_publish_task(completed)
        .await
        .unwrap();

    let fanout_after_pass1 = runtime
        .session()
        .transport_fanout(&canonical_id)
        .unwrap()
        .expect("fanout retained while inbox_offline owes retry");
    assert!(
        fanout_after_pass1.pow_message.is_none(),
        "no PoW wrap mined yet during Pass 1"
    );

    // Release inbox_slow_pow for both Attempt 1 (pow: 16 refusal) and its reactive retry.
    slow_gate.add_permits(2);
    let remaining_done = remaining.run().await;
    runtime
        .finish_welcome_publish_task(remaining_done)
        .await
        .unwrap();

    let fanout_after_remaining = runtime
        .session()
        .transport_fanout(&canonical_id)
        .unwrap()
        .expect("fanout still retained for inbox_offline");
    let persisted_pow = fanout_after_remaining
        .pow_message
        .as_ref()
        .expect("finish_remaining_pass must persist mined PoW wrap");
    assert!(sealer.message_pow_difficulty(persisted_pow) >= 16);
    assert_ne!(persisted_pow.id, canonical_id);

    drop(runtime);
    let rows = v5_audit_rows(&audit_path);
    let mined_ref = marmot_forensics::v5::NostrEventRef::from_validated_event_id(
        persisted_pow.id.as_slice().try_into().unwrap(),
    );
    let slow_ref =
        marmot_forensics::v5::EndpointRef::from_normalized_url(&inbox_slow_pow.0).unwrap();
    let mined_finished = rows
        .iter()
        .find(|row| {
            row["event"]["type"] == "welcome_publish_finished"
                && row["event"]["outer_event_ref"] == mined_ref.as_str()
        })
        .expect("RemainingPass reactive PoW retry must emit welcome_publish_finished with mined outer_event_ref");
    let slow_res = mined_finished["event"]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|res| res["endpoint_ref"] == slow_ref.as_str())
        .expect("slow relay acknowledged mined event");
    assert_eq!(slow_res["status"], "acknowledged", "{slow_res}");
}

/// mdk#5185: `DurableTransportFanout` retires `TerminalRejected` Welcome
/// targets (`invalid:`, `blocked:`, `too-large:`) immediately after the first
/// rejection so maintenance stops resending to them, continues retrying
/// transient `RetryableUnavailable` targets, and emits no `PublishFailure`
/// once `accepted_total >= required_acks`.
#[tokio::test]
async fn durable_welcome_fanout_retires_terminal_rejected_targets_and_skips_publish_failure_after_quorum()
{
    type ScriptedOutcome = Result<
        (),
        (
            TransportEndpointFailureKind,
            Option<TransportEndpointRejectionCategory>,
            &'static str,
        ),
    >;

    #[derive(Clone, Default)]
    struct ScriptedTerminalWelcomeAdapter {
        attempts: Arc<Mutex<std::collections::HashMap<String, usize>>>,
        outcomes: Arc<Mutex<std::collections::HashMap<String, ScriptedOutcome>>>,
    }

    #[async_trait::async_trait]
    impl TransportAdapter for ScriptedTerminalWelcomeAdapter {
        async fn activate_account(
            &self,
            _activation: TransportAccountActivation,
        ) -> Result<(), TransportAdapterError> {
            Ok(())
        }

        async fn sync_account_groups(
            &self,
            _sync: TransportGroupSync,
        ) -> Result<(), TransportAdapterError> {
            Ok(())
        }

        async fn deactivate_account(
            &self,
            _account_id: &MemberId,
        ) -> Result<(), TransportAdapterError> {
            Ok(())
        }

        async fn publish(
            &self,
            request: TransportPublishRequest,
        ) -> Result<TransportPublishReport, TransportAdapterError> {
            let mut accepted = Vec::new();
            let mut failed = Vec::new();
            for endpoint in request.target.endpoints() {
                *self
                    .attempts
                    .lock()
                    .unwrap()
                    .entry(endpoint.0.clone())
                    .or_default() += 1;
                match self.outcomes.lock().unwrap().get(&endpoint.0).cloned() {
                    Some(Ok(())) => accepted.push(TransportEndpointReceipt {
                        endpoint: endpoint.clone(),
                        accepted_at: Some(Timestamp(300_000)),
                        ack_kind: None,
                    }),
                    Some(Err((kind, rejection_category, reason))) => {
                        failed.push(TransportEndpointFailure {
                            pre_send: false,
                            endpoint: endpoint.clone(),
                            reason: reason.into(),
                            kind,
                            rejection_category,
                            size_class: None,
                            required_pow_difficulty: None,
                        });
                    }
                    None => panic!("unexpected endpoint {}", endpoint.0),
                }
            }
            if accepted.is_empty() && !failed.is_empty() {
                return Err(TransportAdapterError::PublishEndpoints(
                    cgka_traits::TransportPublishFailure {
                        summary: "all attempted endpoints rejected or failed".into(),
                        message_id: Some(request.message.id),
                        endpoint_failures: failed,
                        event_size_class: None,
                    },
                ));
            }
            Ok(TransportPublishReport {
                message_id: request.message.id,
                accepted,
                failed,
                required_acks: request.required_acks,
            })
        }

        async fn receive(&self) -> Result<Option<cgka_traits::TransportDelivery>, TransportAdapterError> {
            Ok(None)
        }
    }

    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("mdk 5185 terminal rejected welcome key");
    let wall = Arc::new(TestWallClock::new(300_000));
    let mut bob = AccountDeviceSession::open(
        mock_session_config(
            dir.path().join("bob.sqlite"),
            &key,
            b"bob",
            Arc::new(MockSealer),
        )
        .protocol_profile(ProtocolProfile::Current),
    )
    .unwrap();
    let bob_id = bob.self_id();
    let bob_kp = sourced_key_package(&mut bob, 0x51).await;

    let ok_ep = TransportEndpoint("wss://ok.example/".into());
    let invalid_ep = TransportEndpoint("wss://invalid.example/".into());
    let blocked_ep = TransportEndpoint("wss://blocked.example/".into());
    let ratelimited_ep = TransportEndpoint("wss://ratelimited.example/".into());
    let down_ep = TransportEndpoint("wss://down.example/".into());

    let adapter = ScriptedTerminalWelcomeAdapter::default();
    {
        let mut outcomes = adapter.outcomes.lock().unwrap();
        outcomes.insert(ok_ep.0.clone(), Ok(()));
        outcomes.insert(
            invalid_ep.0.clone(),
            Err((
                TransportEndpointFailureKind::TerminalRejected,
                Some(TransportEndpointRejectionCategory::Invalid),
                "invalid: event rejected",
            )),
        );
        outcomes.insert(
            blocked_ep.0.clone(),
            Err((
                TransportEndpointFailureKind::TerminalRejected,
                Some(TransportEndpointRejectionCategory::Blocked),
                "blocked: policy",
            )),
        );
        outcomes.insert(
            ratelimited_ep.0.clone(),
            Err((
                TransportEndpointFailureKind::RetryableUnavailable,
                Some(TransportEndpointRejectionCategory::RateLimited),
                "rate-limited: slow down",
            )),
        );
        outcomes.insert(
            down_ep.0.clone(),
            Err((
                TransportEndpointFailureKind::RetryableUnavailable,
                None,
                "connection reset",
            )),
        );
    }

    let routing = pow_routing(
        bob_id.clone(),
        vec![
            ok_ep.clone(),
            invalid_ep.clone(),
            blocked_ep.clone(),
            ratelimited_ep.clone(),
            down_ep.clone(),
        ],
    )
    .required_acks(1);

    let alice_session = AccountDeviceSession::open(
        mock_session_config(
            dir.path().join("alice.sqlite"),
            &key,
            b"alice",
            Arc::new(MockSealer),
        )
        .protocol_profile(ProtocolProfile::Current),
    )
    .unwrap();
    let audit_path = dir.path().join("terminal-welcome-audit.jsonl");
    let mut runtime = fanout_runtime(alice_session, adapter.clone(), routing, wall.clone());
    runtime
        .audit_recorder()
        .swap(v5_audit_recorder(&audit_path));
    let (_group_id, effects) = runtime
        .create_group(group_request("terminal welcome test", vec![bob_kp]))
        .await
        .unwrap();
    assert!(
        effects.failures.is_empty(),
        "quorum-met Welcome must emit no PublishFailure on terminal secondary rejections: {:?}",
        effects.failures
    );

    let attempts = |ep: &TransportEndpoint| {
        adapter
            .attempts
            .lock()
            .unwrap()
            .get(&ep.0)
            .copied()
            .unwrap_or(0)
    };
    assert_eq!(attempts(&ok_ep), 1);
    assert_eq!(attempts(&invalid_ep), 1);
    assert_eq!(attempts(&blocked_ep), 1);
    assert_eq!(attempts(&ratelimited_ep), 1);
    assert_eq!(attempts(&down_ep), 1);

    // Advance past exponential backoff (30s -> 60s -> 120s) within the
    // secondary retention window and run maintenance twice:
    // `invalid` and `blocked` must receive zero further attempts, while
    // `ratelimited` and `down` continue retrying and no PublishFailure is emitted.
    wall.set(wall.now().0 + 60);
    let pass1 = runtime.run_due_maintenance().await.unwrap();
    assert!(
        pass1.failures.is_empty(),
        "secondary retry after quorum must not emit PublishFailure: {:?}",
        pass1.failures
    );
    wall.set(wall.now().0 + 120);
    let pass2 = runtime.run_due_maintenance().await.unwrap();
    assert!(
        pass2.failures.is_empty(),
        "second secondary retry after quorum must not emit PublishFailure: {:?}",
        pass2.failures
    );

    assert_eq!(
        attempts(&invalid_ep),
        1,
        "TerminalRejected (invalid:) target must not be retried"
    );
    assert_eq!(
        attempts(&blocked_ep),
        1,
        "TerminalRejected (blocked:) target must not be retried"
    );
    assert_eq!(
        attempts(&ratelimited_ep),
        3,
        "retryable RateLimited target must keep retrying on backoff"
    );
    assert_eq!(
        attempts(&down_ep),
        3,
        "transient RetryableUnavailable target must keep retrying on backoff"
    );

    drop(runtime);
    let audit_rows = v5_audit_rows(&audit_path);
    let publish_failure_rows: Vec<_> = audit_rows
        .iter()
        .filter(|row| row["event"]["type"] == "publish_failure")
        .collect();
    assert!(
        publish_failure_rows.is_empty(),
        "quorum-met Welcome secondary retries must emit zero publish_failure audit rows, got: {publish_failure_rows:?}"
    );
}

/// mdk#5185: when every inbox relay terminally refuses a Welcome (zero
/// accepted), scheduled maintenance retires the refused relay across reopen,
/// still runs the below-quorum route-refresh branch, and delivers cleanly once
/// a newly discovered inbox relay appears without re-attempting the refused
/// relay.
#[tokio::test]
async fn all_terminal_rejected_welcome_retires_old_relay_across_reopen_and_delivers_on_new_route() {
    let dir = relaxed_storage_dir().unwrap();
    let key = raw_test_key("mdk 5185 all terminal rejected reopen key");
    let wall = Arc::new(TestWallClock::new(300_000));
    let mut bob = AccountDeviceSession::open(
        mock_session_config(
            dir.path().join("bob.sqlite"),
            &key,
            b"bob",
            Arc::new(MockSealer),
        )
        .protocol_profile(ProtocolProfile::Current),
    )
    .unwrap();
    let bob_id = bob.self_id();
    let bob_kp = sourced_key_package(&mut bob, 0x52).await;

    let refused_ep = TransportEndpoint("wss://refused-only.example/".into());
    let new_ep = TransportEndpoint("wss://new-discovered.example/".into());
    let alice_path = dir.path().join("alice.sqlite");

    let adapter = RecordingAdapter::default();
    adapter.accept_only_endpoints(vec![
        TransportEndpoint("wss://alice-inbox.example/".into()),
        new_ep.clone(),
    ]);

    let initial_routing = pow_routing(bob_id.clone(), vec![refused_ep.clone()]).required_acks(1);
    let alice_session = AccountDeviceSession::open(
        mock_session_config(&alice_path, &key, b"alice", Arc::new(MockSealer))
            .protocol_profile(ProtocolProfile::Current),
    )
    .unwrap();
    let mut runtime = fanout_runtime(alice_session, adapter.clone(), initial_routing, wall.clone());
    let (group_id, _effects) = runtime
        .create_group(group_request("all-refused reopen test", vec![bob_kp]))
        .await
        .unwrap();

    let count_attempts = |ep: &TransportEndpoint| {
        adapter
            .publishes()
            .into_iter()
            .filter(|req| {
                matches!(req.message.envelope, TransportEnvelope::Welcome { .. })
                    && req.target.endpoints().contains(ep)
            })
            .count()
    };
    assert_eq!(count_attempts(&refused_ep), 1);

    // Advance past backoff and run maintenance: refused relay must NOT be
    // retried, while the all-targets-failed branch keeps route refresh active.
    wall.set(wall.now().0 + 120);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(
        count_attempts(&refused_ep),
        1,
        "scheduled maintenance must not retry terminally refused relay"
    );

    // Reopen session/runtime with the same refused route: startup and
    // maintenance must still skip the terminally refused relay.
    drop(runtime);
    let reopened_session = AccountDeviceSession::open(
        mock_session_config(&alice_path, &key, b"alice", Arc::new(MockSealer))
            .protocol_profile(ProtocolProfile::Current),
    )
    .unwrap();
    let mut runtime = fanout_runtime(
        reopened_session,
        adapter.clone(),
        pow_routing(bob_id.clone(), vec![refused_ep.clone()]).required_acks(1),
        wall.clone(),
    );
    wall.set(wall.now().0 + 600);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(
        count_attempts(&refused_ep),
        1,
        "reopened runtime must keep terminally refused relay retired"
    );
    let lookup_plan = runtime.plan_welcome_route_lookups(4, &[]).unwrap();
    assert_eq!(
        lookup_plan.start,
        vec![bob_id.clone()],
        "reopened runtime must queue a route lookup for Bob so a new inbox relay can be discovered"
    );

    // Route refresh discovers `new_ep` alongside `refused_ep`: maintenance
    // delivers to `new_ep` and settles the Welcome without ever re-attempting
    // `refused_ep`.
    drop(runtime);
    let refreshed_session = AccountDeviceSession::open(
        mock_session_config(&alice_path, &key, b"alice", Arc::new(MockSealer))
            .protocol_profile(ProtocolProfile::Current),
    )
    .unwrap();
    let mut runtime = fanout_runtime(
        refreshed_session,
        adapter.clone(),
        pow_routing(bob_id.clone(), vec![refused_ep.clone(), new_ep.clone()]).required_acks(1),
        wall.clone(),
    );
    wall.set(wall.now().0 + 600);
    runtime.run_due_maintenance().await.unwrap();
    assert_eq!(
        count_attempts(&new_ep),
        1,
        "newly discovered inbox relay must receive the Welcome"
    );
    assert_eq!(
        count_attempts(&refused_ep),
        1,
        "old terminally refused relay must remain retired when delivering to new route"
    );
    let outcomes = runtime
        .welcome_delivery_outcomes(Some(&group_id), Some(&bob_id))
        .unwrap();
    assert_eq!(outcomes[0][0].state, WelcomeDeliveryState::RelayAccepted);
}
