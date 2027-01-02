use super::frozen_fanout::due_fanout_targets;
use super::group_mutations::supports_deferred_commit_publish;
use super::*;

include!("query_work_tests.rs");

#[test]
fn audit_failure_projection_keeps_cumulative_uncertainty() {
    use audit_v5::{EndpointFailureKind as AuditFailure, RejectionCategory as AuditCategory};
    use cgka_traits::{
        TransportEndpointFailureKind as Failure, TransportEndpointRejectionCategory as Category,
    };

    for (kind, category, expected_kind, expected_category) in [
        (
            Failure::PossiblyExposed,
            None,
            AuditFailure::PossiblyExposed,
            None,
        ),
        (
            Failure::PossiblyExposed,
            Some(Category::Error),
            AuditFailure::PossiblyExposed,
            Some(AuditCategory::Error),
        ),
        (
            Failure::PossiblyExposed,
            Some(Category::Invalid),
            AuditFailure::PossiblyExposed,
            None,
        ),
        (
            Failure::PossiblyExposed,
            Some(Category::TooLarge),
            AuditFailure::PossiblyExposed,
            None,
        ),
        (
            Failure::PossiblyExposed,
            Some(Category::RateLimited),
            AuditFailure::PossiblyExposed,
            None,
        ),
        (
            Failure::PossiblyExposed,
            Some(Category::AuthRequired),
            AuditFailure::PossiblyExposed,
            None,
        ),
        (
            Failure::TerminalRejected,
            Some(Category::Invalid),
            AuditFailure::TerminalRejected,
            Some(AuditCategory::Invalid),
        ),
    ] {
        let failure = TransportEndpointFailure {
            pre_send: false,
            endpoint: TransportEndpoint("wss://relay.example/".into()),
            reason: "publication refused".into(),
            kind,
            rejection_category: category,
            size_class: None,
            required_pow_difficulty: None,
        };
        let result = v5_failed_endpoint_result(&failure).unwrap_or_else(|| {
            panic!("the audit must retain the endpoint for {kind:?}/{category:?}")
        });
        assert_eq!(result.status, audit_v5::EndpointStatus::Failed);
        assert_eq!(result.failure_kind, Some(expected_kind));
        assert_eq!(result.rejection_category, expected_category);
    }
}

fn failed_frozen_fanout(kind: TransportEndpointFailureKind) -> OutboundFanout {
    let mut fanout = staged_frozen_fanout(None);
    fanout.mark_attempt_started_at(0, 1_000).unwrap();
    fanout
        .record_target_failure(
            0,
            TransportEndpointFailure {
                // An unavailable failure here is a connect failure.
                pre_send: kind == TransportEndpointFailureKind::RetryableUnavailable,
                size_class: None,
                required_pow_difficulty: None,
                endpoint: fanout.request().target.endpoints()[0].clone(),
                reason: "test failure".into(),
                kind,
                rejection_category: None,
            },
        )
        .unwrap();
    fanout
}

/// One group fanout to one relay: a commit with `pending`, else an
/// application message.
fn staged_frozen_fanout(pending: Option<PendingStateRef>) -> OutboundFanout {
    let group_id = GroupId::new(vec![0x11; 16]);
    let transport_group_id = vec![0x22; 32];
    let endpoint = TransportEndpoint("wss://relay.example".into());
    let request = TransportPublishRequest {
        account_id: MemberId::new(vec![0x33; 32]),
        message: TransportMessage {
            id: cgka_traits::MessageId::new(vec![0x44; 32]),
            payload: vec![0x55],
            timestamp: Timestamp(1),
            causal_deps: Vec::new(),
            source: cgka_traits::transport::TransportSource("nostr".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: transport_group_id.clone(),
            },
        },
        target: TransportPublishTarget::Group {
            group_id: group_id.clone(),
            transport_group_id,
            endpoints: vec![endpoint],
        },
        required_acks: 1,
    };
    match pending {
        Some(pending) => {
            OutboundFanout::stage(request, Some(pending), Some(group_id), 1_000).unwrap()
        }
        None => {
            let mut fanout = OutboundFanout::stage(request, None, None, 1_000).unwrap();
            fanout
                .set_application_message(OutboundApplicationMessage {
                    group_id,
                    app_event_id: "event".into(),
                    source_epoch: EpochId(1),
                    retention: cgka_traits::app_event::AppMessageRetentionDecision::new(10, 0),
                    authority: None,
                    gives_way: false,
                })
                .unwrap();
            fanout
        }
    }
}

/// The retry delay follows the target's last recorded failure, not its
/// exposure (mdk#2332). A relay's retryable answer exposes the target, yet
/// it retries after 5 s like a connection never made; an ambiguous
/// failure, or a commit's definitive refusal on an exposed target, backs off
/// from 30 s. That refusal ends an application message's target, which is
/// never due again. All else is the same for both.
#[test]
fn unavailable_fanout_retries_promptly_without_shortening_ambiguous_backoff() {
    use TransportEndpointFailureKind as Kind;
    use TransportEndpointRejectionCategory as Category;

    let failure = |kind, category, pre_send| TransportEndpointFailure {
        pre_send,
        size_class: None,
        required_pow_difficulty: None,
        endpoint: TransportEndpoint("wss://relay.example".into()),
        reason: "test failure".into(),
        kind,
        rejection_category: category,
    };
    let connect_failure = failure(Kind::RetryableUnavailable, None, true);
    let rate_limited = failure(
        Kind::RetryableUnavailable,
        Some(Category::RateLimited),
        false,
    );
    let auth_required = failure(
        Kind::RetryableUnavailable,
        Some(Category::AuthRequired),
        false,
    );
    let timeout = failure(Kind::PossiblyExposed, None, false);
    let invalid = failure(Kind::TerminalRejected, Some(Category::Invalid), false);

    for (publication, pending) in [
        ("application message", None),
        ("commit", Some(PendingStateRef::new(7))),
    ] {
        let mut long_outage = vec![&connect_failure; 10];
        long_outage.push(&timeout);
        // Each case: its attempts' results, whether they expose the
        // target, and when the last attempt (at 1 s) is due again.
        for (case, results, exposed, due_at_ms) in [
            ("connect failure", vec![&connect_failure], false, 6_000),
            ("rate-limited answer", vec![&rate_limited], true, 6_000),
            ("auth-required answer", vec![&auth_required], true, 6_000),
            (
                "connect failure after an answer",
                vec![&rate_limited, &connect_failure],
                true,
                6_000,
            ),
            ("timeout", vec![&timeout], true, 31_000),
            // The second unanswered send in a row doubles the backoff.
            (
                "timeout after a timeout",
                vec![&timeout, &timeout],
                true,
                61_000,
            ),
            // Failed connections before it do not (mdk#4837).
            ("timeout after a long outage", long_outage, true, 31_000),
            (
                "definitive refusal after an answer",
                vec![&rate_limited, &invalid],
                true,
                31_000,
            ),
        ] {
            let mut fanout = staged_frozen_fanout(pending);
            let ended = pending.is_none() && results.last().unwrap().kind == Kind::TerminalRejected;
            for result in results {
                fanout.mark_attempt_started_at(0, 1_000).unwrap();
                fanout.record_target_failure(0, result.clone()).unwrap();
            }
            assert_eq!(fanout.possible_exposure(), exposed, "{publication}, {case}");
            assert_eq!(
                due_fanout_targets(&fanout, due_at_ms - 1).next(),
                None,
                "{publication}, {case}: not due before {due_at_ms} ms"
            );
            assert_eq!(
                due_fanout_targets(&fanout, due_at_ms).next(),
                (!ended).then_some(0),
                "{publication}, {case}: due at {due_at_ms} ms"
            );
        }
    }
}

#[test]
fn size_refusal_does_not_override_prior_possible_exposure() {
    let mut fanout = failed_frozen_fanout(TransportEndpointFailureKind::PossiblyExposed);
    fanout.mark_attempt_started_at(0, 2_000).unwrap();
    fanout
        .record_target_failure(
            0,
            TransportEndpointFailure {
                pre_send: false,
                endpoint: fanout.request().target.endpoints()[0].clone(),
                reason: "relay rejected event (too-large)".into(),
                kind: TransportEndpointFailureKind::TerminalRejected,
                rejection_category: Some(TransportEndpointRejectionCategory::TooLarge),
                size_class: Some(cgka_traits::EventSizeClass::Under64Kib),
                required_pow_difficulty: None,
            },
        )
        .unwrap();
    struct NoLimits;
    impl cgka_traits::EventSizeLimits for NoLimits {
        fn max_event_bytes(&self, _endpoint: &TransportEndpoint) -> Option<usize> {
            None
        }
    }
    assert!(fanout.possible_exposure());
    assert_eq!(OversizedEvent::of_fanout(&fanout, &NoLimits), None);
}

/// A publish outcome records each failed relay's adapter reason, and audit
/// v5 keeps only reasons it knows. Every rejection category must reach v5
/// as its category, not `unclassified` as `too-large` did, and a refusal
/// over a known limit as a failure before exposure (mdk#2334).
#[test]
fn every_relay_rejection_keeps_its_category_in_audit_v5() {
    use TransportEndpointRejectionCategory as Category;

    // One list feeds both an exhaustive match and the cases, so a new
    // category fails to build until it is checked here.
    macro_rules! cases {
        ($($category:ident => $expected:literal),+ $(,)?) => {{
            let _exhaustive = |category: Category| match category {
                $(Category::$category => ()),+
            };
            [$((Category::$category, $expected)),+]
        }};
    }
    // The adapter's reason for each category (`sdk_client.rs`
    // `relay_rejection_endpoint_failure`): an `error:` answer may have
    // reached the relay, so it is reported as an unknown acknowledgement.
    let cases = cases! {
        Duplicate => "relay_rejected_duplicate",
        Pow => "relay_rejected_pow",
        Blocked => "relay_rejected_blocked",
        RateLimited => "relay_rejected_rate_limited",
        Invalid => "relay_rejected_invalid",
        Error => "publish_acknowledgement_unknown",
        Unsupported => "relay_rejected_unsupported",
        AuthRequired => "relay_rejected_auth_required",
        Restricted => "relay_rejected_restricted",
        TooLarge => "relay_rejected_invalid",
    };
    let reasons = cases
        .into_iter()
        .map(|(category, expected)| {
            let reason = match category {
                Category::Error => "publish acknowledgement unknown (error)".to_owned(),
                category => format!("relay rejected event ({})", category.as_str()),
            };
            (reason, expected)
        })
        .chain([(
            TransportEndpointFailure::OVER_KNOWN_LIMIT_REASON.to_owned(),
            "publish_attempt_failed_before_exposure",
        )]);
    for (reason, expected) in reasons {
        let record = AuditRecord::new(
            None,
            AuditEventKind::PublishOutcome {
                msg_id: "00".repeat(32),
                artifact_kind: None,
                target_kind: "group".into(),
                relay_url: None,
                accepted_relay_urls: Vec::new(),
                failed_relays: vec![PublishRelayFailure {
                    relay_url: "wss://relay.example".into(),
                    reason: reason.clone(),
                }],
                required_acks: 1,
                met_required_acks: false,
                transport: None,
                event_age_secs: None,
            },
        );
        let event = serde_json::to_value(audit_v5::Event::Operational(Box::new(
            audit_v5::OperationalEvent::from_audit(record),
        )))
        .unwrap();
        assert_eq!(event["failed_relays"][0]["reason"], expected, "{reason}");
    }
}

#[test]
fn legacy_welcome_diagnosis_requires_an_untouched_complete_snapshot() {
    let mut request = failed_frozen_fanout(TransportEndpointFailureKind::TerminalRejected)
        .request()
        .clone();
    let recipient = MemberId::new(vec![0x66; 32]);
    let endpoint = request.target.endpoints()[0].clone();
    request.message.envelope = TransportEnvelope::Welcome {
        recipient: recipient.clone(),
    };
    request.target = TransportPublishTarget::Inbox {
        recipient,
        endpoints: vec![endpoint.clone()],
    };
    let mut fanout = DurableTransportFanout {
        id: request.message.id.clone(),
        group_id: None,
        evolution_id: None,
        exact_message: request.message.clone(),
        pow_message: None,
        target: request.target,
        targets: vec![new_fanout_target(endpoint.clone())],
        required_acks: 1,
        evolution_confirmed: false,
        possible_exposure: false,
        created_at: Timestamp(1),
        bounded_until: None,
    };
    let result = Err(TransportAdapterError::PublishEndpoints(
        cgka_traits::TransportPublishFailure::with_endpoint_failures(
            "size refusal",
            vec![TransportEndpointFailure {
                pre_send: false,
                endpoint,
                reason: "relay rejected event (too-large)".into(),
                kind: TransportEndpointFailureKind::TerminalRejected,
                rejection_category: Some(TransportEndpointRejectionCategory::TooLarge),
                size_class: Some(cgka_traits::EventSizeClass::Under64Kib),
                required_pow_difficulty: None,
            }],
        ),
    ));
    struct TestLimits {
        auth_required: std::collections::HashSet<String>,
    }
    impl cgka_traits::EventSizeLimits for TestLimits {
        fn max_event_bytes(&self, _endpoint: &TransportEndpoint) -> Option<usize> {
            None
        }
        fn welcome_ineligible(&self, endpoint: &TransportEndpoint) -> bool {
            self.auth_required.contains(endpoint.as_str())
        }
    }
    let no_limits = TestLimits {
        auth_required: std::collections::HashSet::new(),
    };
    assert_eq!(
        OversizedEvent::of_first_legacy_welcome_attempt(&fanout, &result, &no_limits),
        Some(OversizedEvent {
            artifact: OversizedArtifact::Welcome,
            size_class: cgka_traits::EventSizeClass::Under64Kib
        })
    );
    fanout.targets[0].attempt_count = 1;
    fanout.targets[0].state = TransportFanoutAttemptState::AttemptedFailed;
    fanout.targets[0].failure_code = Some("transport_rejected".into());
    assert_eq!(
        OversizedEvent::of_first_legacy_welcome_attempt(&fanout, &result, &no_limits),
        None,
        "coarse prior evidence cannot be reconstructed as definite"
    );
    fanout.targets[0].attempt_count = 0;
    fanout.targets[0].state = TransportFanoutAttemptState::Unattempted;
    fanout.targets[0].failure_code = None;
    fanout.possible_exposure = true;
    assert_eq!(
        OversizedEvent::of_first_legacy_welcome_attempt(&fanout, &result, &no_limits),
        None
    );
    fanout.possible_exposure = false;
    let other = TransportEndpoint("wss://second.example".into());
    let TransportPublishTarget::Inbox { endpoints, .. } = &mut fanout.target else {
        unreachable!()
    };
    endpoints.push(other.clone());
    fanout.targets.push(new_fanout_target(other.clone()));
    assert_eq!(
        OversizedEvent::of_first_legacy_welcome_attempt(&fanout, &result, &no_limits),
        None,
        "a partial endpoint list cannot prove the original snapshot refused"
    );
    // An auth-required relay rejecting with AuthRequired must not mask a
    // size refusal on the only eligible relay.
    let auth_limits = TestLimits {
        auth_required: [other.0.clone()].into_iter().collect(),
    };
    let combined = Err(TransportAdapterError::PublishEndpoints(
        cgka_traits::TransportPublishFailure::with_endpoint_failures(
            "publish rejected",
            vec![
                TransportEndpointFailure {
                    pre_send: true,
                    endpoint: fanout.targets[0].endpoint.clone(),
                    reason: TransportEndpointFailure::OVER_KNOWN_LIMIT_REASON.into(),
                    kind: TransportEndpointFailureKind::TerminalRejected,
                    rejection_category: Some(TransportEndpointRejectionCategory::TooLarge),
                    size_class: Some(cgka_traits::EventSizeClass::Under64Kib),
                    required_pow_difficulty: None,
                },
                TransportEndpointFailure {
                    pre_send: false,
                    endpoint: other.clone(),
                    reason: "relay rejected event (auth-required)".into(),
                    kind: TransportEndpointFailureKind::TerminalRejected,
                    rejection_category: Some(TransportEndpointRejectionCategory::AuthRequired),
                    size_class: None,
                    required_pow_difficulty: None,
                },
            ],
        ),
    ));
    assert_eq!(
        OversizedEvent::of_first_legacy_welcome_attempt(&fanout, &combined, &auth_limits),
        Some(OversizedEvent {
            artifact: OversizedArtifact::Welcome,
            size_class: cgka_traits::EventSizeClass::Under64Kib
        })
    );
    // When every endpoint is auth-required, fall back to all endpoints so
    // an access-control rejection is not misclassified as EventTooLarge.
    let all_auth_limits = TestLimits {
        auth_required: [fanout.targets[0].endpoint.0.clone(), other.0]
            .into_iter()
            .collect(),
    };
    assert_eq!(
        OversizedEvent::of_first_legacy_welcome_attempt(&fanout, &combined, &all_auth_limits),
        None
    );
}

fn published_message(id: u8) -> PublishedApplicationMessage {
    PublishedApplicationMessage {
        publication_observation: None,
        authority: None,
        group_id: GroupId::new(vec![id]),
        app_event_id: format!("event-{id}"),
        message_id: cgka_traits::MessageId::new(vec![id]),
        source_epoch: EpochId(u64::from(id)),
        retention: cgka_traits::app_event::AppMessageRetentionDecision::new(10, 0),
    }
}

#[test]
fn extending_effects_preserves_published_application_messages() {
    let first = published_message(1);
    let second = published_message(2);
    let first_superseded = SupersededIntentReport {
        group_id: GroupId::new(vec![3]),
        commit_id: cgka_traits::MessageId::new(vec![4]),
        kind: cgka_traits::engine::SupersededIntentKind::GroupProfile,
        outcome: cgka_traits::engine::SupersededIntentOutcome::Conflict,
        reason: "profile_changed",
    };
    let second_superseded = SupersededIntentReport {
        group_id: GroupId::new(vec![5]),
        commit_id: cgka_traits::MessageId::new(vec![6]),
        kind: cgka_traits::engine::SupersededIntentKind::Invite,
        outcome: cgka_traits::engine::SupersededIntentOutcome::ReinviteRequired,
        reason: "key_packages_consumed",
    };
    let mut combined = AccountDeviceEffects {
        published_app_messages: vec![first.clone()],
        superseded_intents: vec![first_superseded.clone()],
        ..AccountDeviceEffects::default()
    };
    combined.extend(AccountDeviceEffects {
        published_app_messages: vec![second.clone()],
        superseded_intents: vec![second_superseded.clone()],
        ..AccountDeviceEffects::default()
    });

    assert_eq!(combined.published_app_messages, vec![first, second]);
    assert_eq!(
        combined.superseded_intents,
        vec![first_superseded, second_superseded]
    );
}

#[test]
fn deferred_publish_boundary_rejects_non_commit_intents() {
    let group_id = GroupId::new(vec![1]);
    assert!(!supports_deferred_commit_publish(&SendIntent::AppMessage {
        group_id: group_id.clone(),
        payload: Vec::new(),
        expected_epoch: None,
        only_to_members: None,
    }));
    assert!(!supports_deferred_commit_publish(&SendIntent::Leave {
        group_id: group_id.clone(),
    }));
    assert!(supports_deferred_commit_publish(
        &SendIntent::RemoveMembers {
            group_id,
            members: Vec::new(),
        }
    ));
}

#[derive(Clone, Default)]
struct DummyRuntimeAdapter;

#[async_trait::async_trait]
impl TransportAdapter for DummyRuntimeAdapter {
    async fn activate_account(
        &self,
        _activation: cgka_traits::TransportAccountActivation,
    ) -> Result<(), TransportAdapterError> {
        Ok(())
    }

    async fn sync_account_groups(
        &self,
        _sync: cgka_traits::TransportGroupSync,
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
        Ok(TransportPublishReport {
            message_id: request.message.id,
            accepted: request
                .target
                .endpoints()
                .iter()
                .cloned()
                .map(|endpoint| cgka_traits::TransportEndpointReceipt {
                    endpoint,
                    accepted_at: None,
                    ack_kind: None,
                })
                .collect(),
            failed: Vec::new(),
            required_acks: request.required_acks,
        })
    }

    async fn receive(&self) -> Result<Option<TransportDelivery>, TransportAdapterError> {
        Ok(None)
    }
}

struct DummyUnitPeeler;

impl cgka_traits::peeler::TransportPeeler for DummyUnitPeeler {
    fn peel_group_message(
        &self,
        msg: &cgka_traits::peeler::PreparedGroupMessage<'_>,
        _ctx: &cgka_traits::GroupContextSnapshot,
    ) -> Result<cgka_traits::ingest::PeeledMessage, cgka_traits::error::PeelerError> {
        Ok(cgka_traits::ingest::PeeledMessage {
            id: msg.message.id.clone(),
            group_id: None,
            sender: None,
            content: cgka_traits::ingest::PeeledContent::MlsMessage {
                bytes: msg.message.payload.clone(),
            },
            origin: msg.message.clone(),
        })
    }

    fn wrap_group_message(
        &self,
        payload: &cgka_traits::EncryptedPayload,
        _ctx: &cgka_traits::GroupContextSnapshot,
    ) -> Result<TransportMessage, cgka_traits::error::PeelerError> {
        Ok(TransportMessage {
            id: cgka_traits::MessageId::new(vec![0x11; 32]),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: vec![],
            },
            payload: payload.ciphertext.clone(),
            timestamp: Timestamp(0),
            causal_deps: Vec::new(),
            source: cgka_traits::TransportSource("unit-test".into()),
        })
    }
}

struct DummyUnitSealer;

#[async_trait::async_trait]
impl cgka_traits::peeler::InboxSealer for DummyUnitSealer {
    async fn unseal(
        &self,
        msg: &TransportMessage,
    ) -> Result<cgka_traits::ingest::PeeledMessage, cgka_traits::error::PeelerError> {
        Ok(cgka_traits::ingest::PeeledMessage {
            id: msg.id.clone(),
            group_id: None,
            sender: None,
            content: cgka_traits::ingest::PeeledContent::Welcome {
                created_at: None,
                bytes: msg.payload.clone(),
                key_package_event_id: None,
                ratchet_tree_reference: None,
                key_package_ref: None,
                pq_welcome: None,
            },
            origin: msg.clone(),
        })
    }

    async fn seal_welcome(
        &self,
        welcome: &cgka_traits::OutboundWelcome,
    ) -> Result<TransportMessage, cgka_traits::error::PeelerError> {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"unit-sealed-welcome");
        hasher.update(welcome.local_id.as_slice());
        hasher.update(welcome.recipient.as_slice());
        Ok(TransportMessage {
            id: cgka_traits::MessageId::new(hasher.finalize().to_vec()),
            envelope: TransportEnvelope::Welcome {
                recipient: welcome.recipient.clone(),
            },
            payload: welcome.payload.ciphertext.clone(),
            timestamp: Timestamp(0),
            causal_deps: Vec::new(),
            source: cgka_traits::TransportSource("unit-test".into()),
        })
    }

    async fn seal_group_recovery(
        &self,
        _recovery: &cgka_traits::GroupRecoveryMessage,
        _recipient: &MemberId,
    ) -> Result<TransportMessage, cgka_traits::error::PeelerError> {
        Err(cgka_traits::error::PeelerError::WrapFailed("unused".into()))
    }

    fn sealed_welcome_len(&self, welcome: &cgka_traits::OutboundWelcome) -> usize {
        welcome.payload.ciphertext.len()
    }
}

fn unit_deterministic_keys(name: &[u8]) -> nostr::prelude::Keys {
    use sha2::{Digest, Sha256};
    let mut counter = 0u64;
    loop {
        let mut hasher = Sha256::new();
        hasher.update(b"marmot-session-unit-test-key-v1");
        hasher.update(name);
        hasher.update(counter.to_be_bytes());
        let secret = hasher.finalize();
        if let Ok(keys) = nostr::prelude::Keys::parse(&hex::encode(secret)) {
            return keys;
        }
        counter += 1;
    }
}

struct UnitProofSigner(nostr::prelude::Keys);

impl cgka_engine::account_identity_proof::AccountIdentityProofSigner for UnitProofSigner {
    fn sign_account_identity_proof(
        &self,
        request: &cgka_engine::account_identity_proof::AccountIdentityProofRequest,
    ) -> Result<[u8; 64], String> {
        use nostr::prelude::FinalizeEvent;
        let event = request
            .proof_event()
            .and_then(|event| event.finalize(&self.0).map_err(|err| err.to_string()))?;
        request.signature_from_signed_event(event)
    }
}

type UnitRuntime = AccountDeviceRuntime<DummyRuntimeAdapter>;

fn unit_test_runtime_with_db(
    dir: &std::path::Path,
    name: &str,
) -> (
    std::path::PathBuf,
    storage_sqlite::SqlCipherKey,
    UnitRuntime,
) {
    use storage_sqlite::SqlCipherKey;
    let path = dir.join(format!("{name}.sqlite"));
    const UNIT_TEST_KEY: [u8; 32] = [0x71; 32];
    let key = SqlCipherKey::raw(UNIT_TEST_KEY);
    let keys = unit_deterministic_keys(name.as_bytes());
    let identity = keys.public_key().to_bytes().to_vec();
    let cfg = SessionConfig::new(
        path.clone(),
        SqlCipherKey::raw(UNIT_TEST_KEY),
        identity,
        Box::new(DummyUnitPeeler),
        Arc::new(DummyUnitSealer),
    )
    .protocol_profile(cgka_traits::group::ProtocolProfile::Current)
    .account_identity_proof_signer(Arc::new(UnitProofSigner(keys)));
    let session = AccountDeviceSession::open(cfg).unwrap();
    let runtime = AccountDeviceRuntime::new(
        session,
        DummyRuntimeAdapter,
        StaticTransportRouting::new(Vec::new()),
        NoopKeyPackagePublisher,
    );
    (path, key, runtime)
}

fn unit_test_runtime(dir: &std::path::Path, name: &str) -> UnitRuntime {
    unit_test_runtime_with_db(dir, name).2
}

async fn unit_create_group_with_member(
    session: &mut AccountDeviceSession,
    name: &str,
    kp: cgka_traits::engine::KeyPackage,
) -> crate::session::CreateGroupEffects {
    session
        .create_group(cgka_traits::engine::CreateGroupRequest {
            name: name.into(),
            description: String::new(),
            members: vec![kp],
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        })
        .await
        .unwrap()
}

fn welcome_id(effects: &SessionEffects) -> cgka_traits::MessageId {
    match &effects.publish[..] {
        [PublishWork::GroupCreated { welcomes, .. }] => welcomes[0].local_id.clone(),
        [PublishWork::FoundingGroupCreated { welcomes }] => welcomes[0].id.clone(),
        other => panic!("unexpected create work: {other:?}"),
    }
}

async fn confirm_creates(session: &mut AccountDeviceSession, creates: &[&SessionEffects]) {
    for effects in creates {
        if let [PublishWork::GroupCreated { pending, .. }] = &effects.publish[..] {
            session.confirm_published(*pending).await.unwrap();
        }
    }
}

fn seed_group_fanouts<const N: usize>(
    runtime: &UnitRuntime,
    groups: [(&GroupId, u8); N],
) -> [cgka_traits::MessageId; N] {
    use cgka_traits::storage::OutboundFanoutStorage;
    let fanouts = groups.map(|(gid, byte)| {
        OutboundFanout::stage(
            TransportPublishRequest {
                account_id: runtime.session.self_id(),
                message: TransportMessage {
                    id: cgka_traits::MessageId::new(vec![byte; 32]),
                    envelope: TransportEnvelope::GroupMessage {
                        transport_group_id: vec![byte; 32],
                    },
                    payload: vec![byte],
                    timestamp: Timestamp(10),
                    causal_deps: Vec::new(),
                    source: cgka_traits::TransportSource("unit-test".into()),
                },
                target: TransportPublishTarget::Group {
                    group_id: gid.clone(),
                    transport_group_id: vec![byte; 32],
                    endpoints: vec![TransportEndpoint("wss://f.example".into())],
                },
                required_acks: 1,
            },
            None,
            Some(gid.clone()),
            1_000,
        )
        .unwrap()
    });
    for fanout in &fanouts {
        runtime.session.storage.put_outbound_fanout(fanout).unwrap();
    }
    fanouts.map(|fanout| fanout.message_id().clone())
}

fn seed_group_maps(runtime: &mut UnitRuntime, groups: &[&GroupId]) {
    for &gid in groups {
        runtime
            .pending_leaf_reconciliations
            .insert(gid.clone(), None);
        runtime
            .component_migration_checked_at
            .insert(gid.clone(), Duration::from_secs(1));
        runtime
            .account_devices_activation
            .schedule(gid, cgka_traits::Timestamp(50));
        runtime.unread_welcome_groups.push(gid.clone());
        runtime.unread_expiry_groups.push(gid.clone());
    }
}

fn seed_tails(runtime: &mut UnitRuntime, tails: &[(&GroupId, &cgka_traits::MessageId, usize)]) {
    for &(group_id, id, _) in tails {
        runtime
            .prepared_outbound_fanout_tails
            .push(PreparedOutboundFanoutTail::new(
                id.clone(),
                Some(group_id.clone()),
                None,
                Vec::new(),
            ));
    }
    for &(_, id, index) in tails {
        runtime
            .detached_outbound_fanout_tails
            .insert(id.clone(), vec![index]);
    }
}

fn assert_tails(
    runtime: &UnitRuntime,
    forgotten: &[&cgka_traits::MessageId],
    kept: &cgka_traits::MessageId,
) {
    assert_eq!(
        runtime
            .prepared_outbound_fanout_tails
            .iter()
            .map(|t| t.message_id())
            .collect::<Vec<_>>(),
        vec![kept]
    );
    for id in forgotten {
        assert!(!runtime.detached_outbound_fanout_tails.contains_key(*id));
    }
    assert!(runtime.detached_outbound_fanout_tails.contains_key(kept));
}

#[tokio::test]
async fn forget_group_local_clears_all_group_scoped_runtime_maps() {
    let dir = tempfile::tempdir().unwrap();
    let mut bob = unit_test_runtime(dir.path(), "bob");
    let kp_forgotten = bob.session.fresh_key_package().await.unwrap();
    let kp_kept = bob.session.fresh_key_package().await.unwrap();

    let mut runtime = unit_test_runtime(dir.path(), "alice");
    let forgotten_created =
        unit_create_group_with_member(&mut runtime.session, "forgotten", kp_forgotten).await;
    let kept_created = unit_create_group_with_member(&mut runtime.session, "kept", kp_kept).await;
    let forgotten = forgotten_created.group_id;
    let kept = kept_created.group_id;

    let w_forgotten = welcome_id(&forgotten_created.effects);
    let w_kept = welcome_id(&kept_created.effects);
    confirm_creates(
        &mut runtime.session,
        &[&forgotten_created.effects, &kept_created.effects],
    )
    .await;

    // Seed obligations + fanouts in SQLite for both groups before forgetting.
    let ob_forgotten = runtime.schedule_manual_self_update(&forgotten).unwrap();
    let ob_kept = runtime.schedule_manual_self_update(&kept).unwrap();

    let [f_forgotten_id, f_kept_id] =
        seed_group_fanouts(&runtime, [(&forgotten, 0xA1), (&kept, 0xB2)]);

    // Populate every group-scoped runtime map/vec for both `forgotten` and `kept`.
    seed_group_maps(&mut runtime, &[&forgotten, &kept]);

    let mk_recovery = |gid: &GroupId, byte: u8| storage_sqlite::GroupRecoveryRecord {
        group_id: gid.clone(),
        request_id: [byte; 32],
        role: storage_sqlite::GroupRecoveryRole::Recipient,
        peer: MemberId::new(vec![byte; 32]),
        leaf_index: 0,
        local_state_token: None,
        expires_at: 1_000,
        retry_at: 100,
        attempts: 0,
        total_attempts: 0,
        candidate_set_hash: None,
        native_epoch: None,
        observed_epoch: None,
        remote_rearmed: false,
        commit_started_at: None,
        phase: storage_sqlite::GroupRecoveryPhase::Request,
        message: cgka_traits::GroupRecoveryMessage {
            group_id: gid.clone(),
            request_id: [byte; 32],
            expires_at: 1_000,
            body: cgka_traits::GroupRecoveryBody::Request {
                device_key_hash: [byte; 32],
            },
        },
        outbound: None,
        commit_id: None,
    };
    let r_forgotten = mk_recovery(&forgotten, 0xC1);
    let r_kept = mk_recovery(&kept, 0xD2);
    runtime
        .session
        .storage
        .put_group_recovery(&r_forgotten)
        .unwrap();
    runtime.session.storage.put_group_recovery(&r_kept).unwrap();
    runtime.recovery_turn.push(r_forgotten);
    runtime.recovery_turn.push(r_kept);

    seed_tails(
        &mut runtime,
        &[(&forgotten, &f_forgotten_id, 0), (&kept, &f_kept_id, 0)],
    );

    runtime.watched_welcomes.push(w_forgotten.clone());
    runtime.watched_welcomes.push(w_kept.clone());
    runtime.v5_prepared_welcomes.insert(w_forgotten.clone());
    runtime.v5_prepared_welcomes.insert(w_kept.clone());
    for ids in [&runtime.v5_withdrawn_welcomes, &runtime.v5_expired_welcomes] {
        ids.lock()
            .unwrap()
            .extend([w_forgotten.clone(), w_kept.clone()]);
    }
    runtime
        .expiries_to_record
        .lock()
        .unwrap()
        .extend([w_forgotten.clone(), w_kept.clone()]);
    runtime.welcome_delivery_changes.lock().unwrap().extend([
        (forgotten.clone(), bob.self_id()),
        (kept.clone(), bob.self_id()),
    ]);

    assert!(runtime.forget_group_local(&forgotten).unwrap());

    assert!(
        !runtime
            .pending_leaf_reconciliations
            .contains_key(&forgotten)
    );
    assert!(runtime.pending_leaf_reconciliations.contains_key(&kept));
    assert!(
        !runtime
            .component_migration_checked_at
            .contains_key(&forgotten)
    );
    assert!(runtime.component_migration_checked_at.contains_key(&kept));
    assert!(!runtime.account_devices_activation.is_scheduled(&forgotten));
    assert!(runtime.account_devices_activation.is_scheduled(&kept));
    assert_eq!(runtime.unread_welcome_groups, vec![kept.clone()]);
    assert_eq!(runtime.unread_expiry_groups, vec![kept.clone()]);
    assert_eq!(
        runtime
            .recovery_turn
            .iter()
            .map(|r| r.group_id.clone())
            .collect::<Vec<_>>(),
        vec![kept.clone()]
    );
    assert!(
        !runtime
            .maintenance_quiet_monotonic
            .contains_key(&ob_forgotten)
    );
    assert!(runtime.maintenance_quiet_monotonic.contains_key(&ob_kept));
    assert_tails(&runtime, &[&f_forgotten_id], &f_kept_id);
    assert_eq!(runtime.watched_welcomes, vec![w_kept.clone()]);
    assert!(!runtime.v5_prepared_welcomes.contains(&w_forgotten));
    assert!(runtime.v5_prepared_welcomes.contains(&w_kept));
    for ids in [&runtime.v5_withdrawn_welcomes, &runtime.v5_expired_welcomes] {
        assert!(!ids.lock().unwrap().contains(&w_forgotten));
        assert!(ids.lock().unwrap().contains(&w_kept));
    }
    assert_eq!(*runtime.expiries_to_record.lock().unwrap(), vec![w_kept]);
    assert_eq!(
        *runtime.welcome_delivery_changes.lock().unwrap(),
        vec![(kept, bob.self_id())]
    );
}

#[tokio::test]
async fn forget_group_chain_local_scrubs_predecessor_and_head_in_one_wipe() {
    let dir = tempfile::tempdir().unwrap();
    let mut bob = unit_test_runtime(dir.path(), "bob-chain");
    let kp_g1 = bob.session.fresh_key_package().await.unwrap();
    let kp_g2 = bob.session.fresh_key_package().await.unwrap();
    let kp_kept = bob.session.fresh_key_package().await.unwrap();

    let mut runtime = unit_test_runtime(dir.path(), "alice-chain");
    let c_g1 = unit_create_group_with_member(&mut runtime.session, "hop1", kp_g1).await;
    let c_g2 = unit_create_group_with_member(&mut runtime.session, "hop2", kp_g2).await;
    let c_kept = unit_create_group_with_member(&mut runtime.session, "kept", kp_kept).await;
    let g1 = c_g1.group_id;
    let g2 = c_g2.group_id;
    let kept = c_kept.group_id;

    let w_g1 = welcome_id(&c_g1.effects);
    let w_g2 = welcome_id(&c_g2.effects);
    let w_kept = welcome_id(&c_kept.effects);
    confirm_creates(
        &mut runtime.session,
        &[&c_g1.effects, &c_g2.effects, &c_kept.effects],
    )
    .await;

    let ob_g1 = runtime.schedule_manual_self_update(&g1).unwrap();
    let ob_g2 = runtime.schedule_manual_self_update(&g2).unwrap();
    let ob_kept = runtime.schedule_manual_self_update(&kept).unwrap();

    let [f_g1_id, f_g2_id, f_kept_id] =
        seed_group_fanouts(&runtime, [(&g1, 0x91), (&g2, 0x92), (&kept, 0x93)]);
    seed_group_maps(&mut runtime, &[&g1, &g2, &kept]);
    seed_tails(
        &mut runtime,
        &[
            (&g1, &f_g1_id, 1),
            (&g2, &f_g2_id, 2),
            (&kept, &f_kept_id, 3),
        ],
    );
    runtime
        .session
        .detached_welcome_publishes
        .extend([w_g1.clone(), w_g2.clone(), w_kept.clone()]);
    runtime
        .watched_welcomes
        .extend([w_g1.clone(), w_g2.clone(), w_kept.clone()]);
    runtime
        .v5_prepared_welcomes
        .extend([w_g1.clone(), w_g2.clone(), w_kept.clone()]);
    runtime
        .expiries_to_record
        .lock()
        .unwrap()
        .extend([w_g1.clone(), w_g2.clone(), w_kept.clone()]);
    runtime.welcome_delivery_changes.lock().unwrap().extend([
        (g1.clone(), bob.self_id()),
        (g2.clone(), bob.self_id()),
        (kept.clone(), bob.self_id()),
    ]);

    // Stitch a real `g1 -> g2` app continuity edge so the single storage wipe of
    // head `g2` must durably erase predecessor `g1` too.
    let (g1_hex, g2_hex, kept_hex) = (
        hex::encode(g1.as_slice()),
        hex::encode(g2.as_slice()),
        hex::encode(kept.as_slice()),
    );
    runtime
        .session
        .storage
        .execute_batch_for_test(&format!(
            "INSERT OR IGNORE INTO account_groups(group_id_hex, endpoint, updated_at)
             VALUES ('{g1_hex}', '', 0), ('{g2_hex}', '', 0), ('{kept_hex}', '', 0);
             INSERT INTO app_group_reinit_continuity
             (predecessor_group_id_hex, successor_group_id_hex, old_group_epoch, new_ciphersuite, stitched_at)
             VALUES ('{g1_hex}', '{g2_hex}', 1, 32, 1);"
        ))
        .unwrap();
    assert_eq!(
        runtime
            .session
            .storage
            .app_storage()
            .reinit_lineage_chain_hex_rw(&g2_hex)
            .unwrap(),
        vec![g1_hex.clone(), g2_hex.clone()]
    );

    assert!(
        runtime
            .forget_group_chain_local(&g2, std::slice::from_ref(&g1))
            .unwrap()
    );

    // Durable erasure: both hops are gone from storage and marked forgotten,
    // the continuity edge is removed, and the unrelated group survives.
    {
        use cgka_traits::storage::{GroupStorage as _, MaintenanceStorage as _};
        let storage = &runtime.session.storage;
        for hop in [&g1, &g2] {
            assert!(matches!(
                storage.get_group(hop),
                Err(cgka_traits::storage::StorageError::NotFound)
            ));
            assert!(storage.is_group_forgotten(hop).unwrap());
            assert!(
                storage
                    .list_maintenance_obligations_for_group(hop)
                    .unwrap_or_default()
                    .is_empty()
            );
        }
        assert!(storage.get_group(&kept).is_ok());
        assert!(!storage.is_group_forgotten(&kept).unwrap());
        assert!(
            storage
                .app_storage()
                .list_reinit_continuity_edges()
                .unwrap()
                .is_empty()
        );
    }

    for hop in [&g1, &g2] {
        assert!(!runtime.pending_leaf_reconciliations.contains_key(hop));
        assert!(!runtime.component_migration_checked_at.contains_key(hop));
        assert!(!runtime.account_devices_activation.is_scheduled(hop));
    }
    assert!(runtime.pending_leaf_reconciliations.contains_key(&kept));
    assert_eq!(runtime.unread_welcome_groups, vec![kept.clone()]);
    assert_eq!(runtime.unread_expiry_groups, vec![kept.clone()]);
    assert!(!runtime.maintenance_quiet_monotonic.contains_key(&ob_g1));
    assert!(!runtime.maintenance_quiet_monotonic.contains_key(&ob_g2));
    assert!(runtime.maintenance_quiet_monotonic.contains_key(&ob_kept));
    assert_tails(&runtime, &[&f_g1_id, &f_g2_id], &f_kept_id);
    assert_eq!(runtime.watched_welcomes, vec![w_kept.clone()]);
    assert!(!runtime.v5_prepared_welcomes.contains(&w_g1));
    assert!(!runtime.v5_prepared_welcomes.contains(&w_g2));
    assert!(runtime.v5_prepared_welcomes.contains(&w_kept));
    assert_eq!(*runtime.expiries_to_record.lock().unwrap(), vec![w_kept]);
    assert_eq!(
        *runtime.welcome_delivery_changes.lock().unwrap(),
        vec![(kept, bob.self_id())]
    );
    let holds = runtime.session.detached_welcome_holds.lock().unwrap();
    for welcome in [&w_g1, &w_g2] {
        assert_eq!(
            holds.get(welcome),
            Some(&Some(crate::session::WelcomeHold::Withdrawn))
        );
    }
}

#[tokio::test]
async fn welcome_retry_tracking_buffers_are_deduplicated_and_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let mut bob = unit_test_runtime(dir.path(), "bob-bound");
    let kp1 = bob.session.fresh_key_package().await.unwrap();
    let kp2 = bob.session.fresh_key_package().await.unwrap();
    let (path, key, mut runtime) = unit_test_runtime_with_db(dir.path(), "bounded");
    let cap = welcome_audit::MAX_PREPARED_WELCOMES_REMEMBERED;

    let c1 = unit_create_group_with_member(&mut runtime.session, "g1", kp1).await;
    let c2 = unit_create_group_with_member(&mut runtime.session, "g2", kp2).await;
    let w1 = welcome_id(&c1.effects);
    let w2 = welcome_id(&c2.effects);
    for id in [&w1, &w2] {
        assert!(matches!(
            runtime
                .session
                .expire_sent_welcome(id, Timestamp(u64::MAX))
                .unwrap(),
            Some(crate::session::WelcomeExpiry::Unrecorded)
        ));
    }

    // Fail `record_sent_welcome_expiry` on UPDATE so both `v5_expired_welcomes`
    // and `expiries_to_record` retain failed retries across the real code path.
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.pragma_update(None, "key", key.as_secret_str())
        .unwrap();
    conn.execute_batch(
        "CREATE TRIGGER fail_welcome_expiry_update
         BEFORE UPDATE ON cgka_messages
         BEGIN SELECT RAISE(ABORT, 'injected welcome update failure'); END;",
    )
    .unwrap();

    {
        let mut recorded = runtime.v5_expired_welcomes.lock().unwrap();
        for i in 0..cap {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
            recorded.insert(cgka_traits::MessageId::new(bytes.to_vec()));
        }
    }
    assert!(!runtime.record_welcome_expiry(&w1));
    assert!(
        runtime.v5_expired_welcomes.lock().unwrap().len() <= cap,
        "v5_expired_welcomes exceeded cap on storage failure"
    );

    for _ in 0..3 {
        runtime.record_welcome_expiry_or_retry(&w1);
    }
    assert_eq!(
        runtime
            .expiries_to_record
            .lock()
            .unwrap()
            .iter()
            .filter(|id| *id == &w1)
            .count(),
        1,
        "expiries_to_record must deduplicate repeated Welcome ids"
    );

    {
        let mut retries = runtime.expiries_to_record.lock().unwrap();
        retries.clear();
        for i in 0..cap {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
            retries.push(cgka_traits::MessageId::new(bytes.to_vec()));
        }
    }
    runtime.record_welcome_expiry_or_retry(&w2);
    assert!(
        runtime.expiries_to_record.lock().unwrap().len() <= cap,
        "expiries_to_record exceeded cap"
    );

    for i in 0..(cap + 32) {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
        let id = cgka_traits::MessageId::new(bytes.to_vec());
        runtime.queue_welcome_delivery_change(&cgka_traits::maintenance::WelcomeDeliveryRecord {
            welcome_id: id,
            group_id: GroupId::new(bytes[..16].to_vec()),
            recipient: MemberId::new(bytes.to_vec()),
            origin_commit_id: None,
            created_at: Timestamp(1),
            attempts: 0,
            last_attempt_at: None,
            accepted_at: None,
            relays: cgka_traits::maintenance::WelcomeRelayCounts::default(),
            last_problem: None,
        });
    }
    assert!(runtime.welcome_delivery_changes.lock().unwrap().len() <= cap);
}

#[test]
fn open_obligation_groups_index_matches_terminal_and_open_membership_and_updates_in_place() {
    let make_obligation = |group_idx: usize, row_idx: usize, phase: MaintenancePhase| {
        let mut group_bytes = [0u8; 16];
        group_bytes[..8].copy_from_slice(&(group_idx as u64).to_be_bytes());
        let mut id_bytes = [0u8; 32];
        id_bytes[..8].copy_from_slice(&(group_idx as u64).to_be_bytes());
        id_bytes[8..16].copy_from_slice(&(row_idx as u64).to_be_bytes());
        MaintenanceObligation {
            id: cgka_traits::MessageId::new(id_bytes.to_vec()),
            group_id: GroupId::new(group_bytes.to_vec()),
            trigger: MaintenanceTrigger::Periodic,
            phase,
            created_at: Timestamp(1_000),
            operational_target_at: None,
            overdue: false,
            eose_deadline_at: None,
            grace_until: None,
            quiet_since: None,
            own_leaf_baseline_hash: None,
            sampled_jitter_ms: 0,
            not_before: None,
            attempt_count: 0,
            semantic_rearm_count: 0,
            last_failure_code: None,
        }
    };

    for group_count in [500usize, 1_000usize] {
        let mut obligations = Vec::with_capacity(group_count * 4);
        let mut groups = Vec::with_capacity(group_count);
        for g in 0..group_count {
            let mut group_bytes = [0u8; 16];
            group_bytes[..8].copy_from_slice(&(g as u64).to_be_bytes());
            groups.push(GroupId::new(group_bytes.to_vec()));
            // Three terminal rows followed by either one open row (even groups)
            // or a fourth terminal row (odd groups).
            obligations.push(make_obligation(g, 0, MaintenancePhase::Complete));
            obligations.push(make_obligation(g, 1, MaintenancePhase::Failed));
            obligations.push(make_obligation(g, 2, MaintenancePhase::Complete));
            let fourth_phase = if g % 2 == 0 {
                MaintenancePhase::Quiet
            } else {
                MaintenancePhase::Failed
            };
            obligations.push(make_obligation(g, 3, fourth_phase));
        }

        let mut index = OpenObligationGroups::from_obligations(&obligations);
        for (g, group_id) in groups.iter().enumerate() {
            assert_eq!(
                index.contains(group_id),
                g % 2 == 0,
                "group {g} of {group_count} mismatch"
            );
        }

        // Recording a terminal obligation must not mark an odd group open,
        // while recording an open obligation updates membership in place.
        let terminal_extra = make_obligation(1, 4, MaintenancePhase::Complete);
        index.record(&terminal_extra);
        assert!(!index.contains(&groups[1]));

        let open_extra = make_obligation(1, 5, MaintenancePhase::Quiet);
        index.record(&open_extra);
        assert!(index.contains(&groups[1]));
    }
}
