use super::*;
use async_trait::async_trait;
use cgka_traits::{MemberId, TransportAdapterError};
use nostr::nips::nip44;
use nostr::nips::nip59::UnwrappedGift;
use nostr::prelude::{Event, Keys, ToBech32};
use std::sync::atomic::{AtomicUsize, Ordering};
use transport_nostr_adapter::{NostrPublishOutcome, NostrSubscription};

const REPORT_RELAY: &str = "wss://reports.example.com";
const SECOND_REPORT_RELAY: &str = "wss://reports-two.example.com";
const APP_RELAY: &str = "wss://relay.example";
const TWO_DAYS: u64 = 2 * 24 * 60 * 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Accept,
    Refuse,
    Unacknowledged,
    Hang,
}

/// Records every publish and answers with the scripted mode.
struct RecordingPublisher {
    mode: Mutex<Mode>,
    publishes: Mutex<Vec<(Vec<TransportEndpoint>, NostrTransportEvent)>>,
    started: tokio::sync::Notify,
    hung: AtomicUsize,
    /// When set, the next publish hangs regardless of `mode`.
    hang_next: std::sync::atomic::AtomicBool,
    /// Wrap ids refused regardless of `mode`.
    refused_ids: Mutex<std::collections::HashSet<String>>,
}

impl RecordingPublisher {
    fn new(mode: Mode) -> Arc<Self> {
        Arc::new(Self {
            mode: Mutex::new(mode),
            publishes: Mutex::new(Vec::new()),
            started: tokio::sync::Notify::new(),
            hung: AtomicUsize::new(0),
            hang_next: std::sync::atomic::AtomicBool::new(false),
            refused_ids: Mutex::default(),
        })
    }

    fn set_mode(&self, mode: Mode) {
        *self.mode.lock().unwrap() = mode;
    }

    fn publishes(&self) -> Vec<(Vec<TransportEndpoint>, NostrTransportEvent)> {
        self.publishes.lock().unwrap().clone()
    }

    fn events(&self) -> Vec<NostrTransportEvent> {
        self.publishes()
            .into_iter()
            .map(|(_, event)| event)
            .collect()
    }
}

fn failures(
    endpoints: &[TransportEndpoint],
    kind: TransportEndpointFailureKind,
) -> Vec<TransportEndpointFailure> {
    endpoints
        .iter()
        .map(|endpoint| TransportEndpointFailure {
            pre_send: false,
            size_class: None,
            required_pow_difficulty: None,
            endpoint: endpoint.clone(),
            reason: "scripted".into(),
            kind,
            rejection_category: None,
        })
        .collect()
}

#[async_trait]
impl NostrRelayClient for RecordingPublisher {
    async fn subscribe(&self, _: NostrSubscription) -> Result<(), TransportAdapterError> {
        Ok(())
    }

    async fn unsubscribe(&self, _: NostrSubscription) -> Result<(), TransportAdapterError> {
        Ok(())
    }

    async fn unsubscribe_account(
        &self,
        _: &MemberId,
        _: &[NostrSubscription],
    ) -> Result<(), TransportAdapterError> {
        Ok(())
    }

    async fn publish_event(
        &self,
        endpoints: &[TransportEndpoint],
        event: &NostrTransportEvent,
        _required_acks: usize,
    ) -> Result<NostrPublishOutcome, TransportAdapterError> {
        self.publishes
            .lock()
            .unwrap()
            .push((endpoints.to_vec(), event.clone()));
        self.started.notify_one();
        let mode = if self.hang_next.swap(false, Ordering::SeqCst) {
            Mode::Hang
        } else if self.refused_ids.lock().unwrap().contains(&event.id) {
            Mode::Refuse
        } else {
            *self.mode.lock().unwrap()
        };
        match mode {
            Mode::Accept => Ok(NostrPublishOutcome::accepted(endpoints.iter().cloned())),
            Mode::Refuse => Ok(NostrPublishOutcome {
                failed: failures(
                    endpoints,
                    TransportEndpointFailureKind::RetryableUnavailable,
                ),
                ..Default::default()
            }),
            Mode::Unacknowledged => Ok(NostrPublishOutcome {
                failed: failures(endpoints, TransportEndpointFailureKind::PossiblyExposed),
                ..Default::default()
            }),
            Mode::Hang => {
                self.hung.fetch_add(1, Ordering::SeqCst);
                std::future::pending().await
            }
        }
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    app: MarmotApp,
    reporter: Keys,
    moderation: Keys,
    publisher: Arc<RecordingPublisher>,
}

impl Fixture {
    fn configured(mode: Mode) -> Self {
        let fixture = Self::unconfigured(mode);
        fixture
            .app
            .set_moderation_report_config(Some(ModerationReportConfig {
                recipient_pubkey: fixture.moderation.public_key().to_hex(),
                relays: vec![REPORT_RELAY.into(), SECOND_REPORT_RELAY.into()],
            }))
            .unwrap();
        fixture
    }

    fn unconfigured(mode: Mode) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let reporter = Keys::generate();
        crate::AccountHome::open(dir.path())
            .import_account("alice", &reporter.secret_key().to_secret_hex())
            .unwrap();
        // Production relay policy: no loopback relays.
        let app = MarmotApp::with_relays_and_config(
            dir.path(),
            vec![APP_RELAY.into()],
            crate::MarmotAppConfig::white_noise(),
        );
        let publisher = RecordingPublisher::new(mode);
        app.install_moderation_report_publisher_for_test(publisher.clone());
        Self {
            _dir: dir,
            app,
            reporter,
            moderation: Keys::generate(),
            publisher,
        }
    }

    async fn submit(
        &self,
        reported: &str,
        reason: ReportReason,
        explanation: &str,
        origin: ModerationReportOrigin,
    ) -> Result<ModerationReportOutcome, AppError> {
        self.app
            .submit_moderation_report("alice", reported, reason, explanation, origin, None)
            .await
    }

    async fn submit_at(
        &self,
        reported: &str,
        now_ms: u64,
    ) -> Result<(ModerationReportOutcome, bool), AppError> {
        self.app
            .submit_moderation_report_at("alice", reported, ReportReason::Spam, "", None, now_ms)
            .await
    }

    fn storage(&self) -> storage_sqlite::SqliteAccountStorage {
        self.app.account_storage("alice").unwrap()
    }

    fn pending(&self) -> Vec<ModerationReportOutboxEntry> {
        self.storage()
            .app_storage()
            .pending_moderation_reports(100)
            .unwrap()
    }
}

struct Unwrapped {
    wrap: Event,
    seal: Event,
    rumor: UnsignedEvent,
}

/// Decrypt every layer with the moderation team's key, checking each signature.
fn unwrap_with(moderation: &Keys, event: &NostrTransportEvent) -> Unwrapped {
    let wrap = event.to_verified_nostr_event().expect("wrap is signed");
    let seal_json = nip44::decrypt(moderation.secret_key(), &wrap.pubkey, &wrap.content).unwrap();
    let seal = Event::from_json(seal_json).unwrap();
    seal.verify().expect("seal is signed");
    let rumor_json = nip44::decrypt(moderation.secret_key(), &seal.pubkey, &seal.content).unwrap();
    let rumor = UnsignedEvent::from_json(rumor_json).unwrap();
    Unwrapped { wrap, seal, rumor }
}

/// An `npub` encoding 32 bytes that are not a secp256k1 x coordinate.
fn off_curve_npub() -> String {
    PublicKey::from_byte_array([0xff; 32]).to_bech32().unwrap()
}

fn now_secs() -> u64 {
    unix_now_ms() / 1000
}

fn tags(rumor: &UnsignedEvent) -> Vec<Vec<String>> {
    rumor
        .tags
        .iter()
        .map(|tag| tag.as_slice().to_vec())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn report_is_a_nip59_wrap_of_a_nip56_rumor_for_the_moderation_key() {
    let fixture = Fixture::configured(Mode::Accept);
    let reported = Keys::generate().public_key();
    let before = now_secs();
    let outcome = fixture
        .submit(
            &reported.to_hex(),
            ReportReason::Impersonation,
            "  pretends to be someone else  ",
            ModerationReportOrigin::Report,
        )
        .await
        .unwrap();
    assert_eq!(outcome.status, ModerationReportStatus::Published);
    assert_eq!(outcome.report_id.len(), 32);
    let after = now_secs();

    let events = fixture.publisher.events();
    assert_eq!(events.len(), 1);
    let Unwrapped { wrap, seal, rumor } = unwrap_with(&fixture.moderation, &events[0]);

    // Gift wrap: kind 1059, one-time key, single p tag to the moderation key.
    assert_eq!(wrap.kind, Kind::GiftWrap);
    assert_ne!(wrap.pubkey, fixture.reporter.public_key());
    assert_ne!(wrap.pubkey, fixture.moderation.public_key());
    assert_eq!(
        wrap.tags
            .iter()
            .map(|tag| tag.as_slice().to_vec())
            .collect::<Vec<_>>(),
        vec![vec![
            "p".to_owned(),
            fixture.moderation.public_key().to_hex()
        ]]
    );
    let wrap_at = wrap.created_at.as_secs();
    assert!(
        wrap_at <= after && wrap_at + TWO_DAYS >= before,
        "wrap timestamp outside NIP-59 bounds"
    );

    // Seal: kind 13, signed by the reporter, no tags, randomized into the past.
    assert_eq!(seal.kind, Kind::Seal);
    assert_eq!(seal.pubkey, fixture.reporter.public_key());
    assert!(seal.tags.is_empty());
    let seal_at = seal.created_at.as_secs();
    assert!(
        seal_at <= after && seal_at + TWO_DAYS >= before,
        "seal timestamp outside NIP-59 bounds"
    );

    // Rumor: unsigned kind 1984 by the reporter with exactly the NIP-56/NIP-32 tags
    // and a NIP-59-randomized timestamp.
    assert_eq!(rumor.kind, Kind::from(1984));
    assert_eq!(rumor.pubkey, fixture.reporter.public_key());
    let rumor_at = rumor.created_at.as_secs();
    assert!(
        rumor_at <= after && rumor_at + TWO_DAYS >= before,
        "rumor timestamp outside NIP-59 bounds"
    );
    assert_eq!(
        tags(&rumor),
        vec![
            vec![
                "p".to_owned(),
                reported.to_hex(),
                "impersonation".to_owned()
            ],
            vec!["L".to_owned(), "chat.whitenoise.report".to_owned()],
            vec![
                "l".to_owned(),
                "report".to_owned(),
                "chat.whitenoise.report".to_owned()
            ],
        ]
    );
    assert_eq!(rumor.content, "pretends to be someone else");

    // The library unwrap agrees and authenticates the reporter through the seal.
    let gift = UnwrappedGift::from_gift_wrap(&fixture.moderation, &wrap).unwrap();
    assert_eq!(gift.sender, fixture.reporter.public_key());
    assert_eq!(gift.rumor.content, rumor.content);
    // Nobody else can open it.
    assert!(UnwrappedGift::from_gift_wrap(&Keys::generate(), &wrap).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_report_is_wrapped_by_a_fresh_one_time_key() {
    let fixture = Fixture::configured(Mode::Accept);
    for _ in 0..3 {
        fixture
            .submit(
                &Keys::generate().public_key().to_hex(),
                ReportReason::Spam,
                "",
                ModerationReportOrigin::Report,
            )
            .await
            .unwrap();
    }
    let wrap_keys = fixture
        .publisher
        .events()
        .iter()
        .map(|event| event.pubkey.clone())
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(wrap_keys.len(), 3);
    assert!(!wrap_keys.contains(&fixture.reporter.public_key().to_hex()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn report_rumor_carries_no_conversation_identifiers() {
    let fixture = Fixture::configured(Mode::Accept);
    let reported = Keys::generate().public_key();
    fixture
        .submit(
            &reported.to_bech32().unwrap(),
            ReportReason::Other,
            "",
            ModerationReportOrigin::BlockAndReport,
        )
        .await
        .unwrap();
    let Unwrapped { rumor, .. } = unwrap_with(&fixture.moderation, &fixture.publisher.events()[0]);
    let names = tags(&rumor)
        .into_iter()
        .map(|tag| tag[0].clone())
        .collect::<Vec<_>>();
    assert_eq!(names, vec!["p", "L", "l"]);
    assert!(
        !names
            .iter()
            .any(|name| ["e", "h", "a", "q", "relays"].contains(&name.as_str()))
    );
    assert_eq!(rumor.content, "", "an empty explanation is omitted");
    assert_eq!(
        tags(&rumor)[2],
        vec!["l", "report", "chat.whitenoise.report"],
        "Block and Report emits the same report label so private blocks are never revealed"
    );
    assert_eq!(
        tags(&rumor)[0],
        vec!["p".to_owned(), reported.to_hex(), "other".to_owned()]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn block_and_report_rumor_tags_match_plain_report_and_dedupe_together() {
    assert_eq!(ModerationReportOrigin::Report.label(), "report");
    assert_eq!(
        ModerationReportOrigin::BlockAndReport.label(),
        "report",
        "BlockAndReport must expose the same wire label as Report"
    );

    let fixture = Fixture::configured(Mode::Accept);
    let reported_plain = Keys::generate().public_key();
    let reported_block = Keys::generate().public_key();

    let plain_outcome = fixture
        .submit(
            &reported_plain.to_hex(),
            ReportReason::Spam,
            "same explanation",
            ModerationReportOrigin::Report,
        )
        .await
        .unwrap();
    fixture
        .submit(
            &reported_block.to_hex(),
            ReportReason::Spam,
            "same explanation",
            ModerationReportOrigin::BlockAndReport,
        )
        .await
        .unwrap();

    let events = fixture.publisher.events();
    assert_eq!(events.len(), 2);
    let plain_rumor = unwrap_with(&fixture.moderation, &events[0]).rumor;
    let block_rumor = unwrap_with(&fixture.moderation, &events[1]).rumor;

    let plain_tags = tags(&plain_rumor);
    let block_tags = tags(&block_rumor);
    assert_eq!(
        plain_tags[1..],
        block_tags[1..],
        "Block and Report must produce indistinguishable label tags from plain Report"
    );
    assert_eq!(
        block_tags[2],
        vec!["l", "report", "chat.whitenoise.report"],
        "outbound rumor must never reveal the private block_user action"
    );
    assert_eq!(plain_rumor.content, block_rumor.content);

    // Repeating the same (reported, reason) via BlockAndReport within the
    // idempotency window must deduplicate rather than minting a second wrap.
    let deduped = fixture
        .submit(
            &reported_plain.to_hex(),
            ReportReason::Spam,
            "same explanation",
            ModerationReportOrigin::BlockAndReport,
        )
        .await
        .unwrap();
    assert_eq!(deduped, plain_outcome);
    assert_eq!(
        fixture.publisher.events().len(),
        2,
        "BlockAndReport after Report for the same target and reason must not emit a second wrap"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn report_rumor_created_at_is_fuzzed_within_nip59_window() {
    let fixture = Fixture::configured(Mode::Accept);
    let before = now_secs();
    for _ in 0..8 {
        fixture
            .submit(
                &Keys::generate().public_key().to_hex(),
                ReportReason::Spam,
                "",
                ModerationReportOrigin::Report,
            )
            .await
            .unwrap();
    }
    let after = now_secs();
    let lower_bound = before.saturating_sub(TWO_DAYS);

    let timestamps = fixture
        .publisher
        .events()
        .iter()
        .map(|event| {
            unwrap_with(&fixture.moderation, event)
                .rumor
                .created_at
                .as_secs()
        })
        .collect::<Vec<_>>();
    assert_eq!(timestamps.len(), 8);
    for &ts in &timestamps {
        assert!(
            (lower_bound..=after).contains(&ts),
            "rumor created_at {ts} outside NIP-59 window [{lower_bound}, {after}]"
        );
    }
    assert!(
        timestamps.iter().any(|&ts| ts < before),
        "rumor created_at stamped exact wall-clock time across all samples: {timestamps:?}"
    );
    let distinct = timestamps
        .iter()
        .copied()
        .collect::<std::collections::HashSet<_>>();
    assert!(
        distinct.len() > 1,
        "rumor created_at must vary across reports instead of using a fixed offset: {timestamps:?}"
    );
}

#[test]
fn explanation_is_trimmed_and_bounded() {
    assert_eq!(normalize_explanation("   "), "");
    assert_eq!(normalize_explanation("\n hello \t"), "hello");
    let long = format!(
        "  {}",
        "é".repeat(MODERATION_REPORT_EXPLANATION_MAX_CHARS + 500)
    );
    let bounded = normalize_explanation(&long);
    assert_eq!(
        bounded.chars().count(),
        MODERATION_REPORT_EXPLANATION_MAX_CHARS
    );
    let cut_at_space = format!(
        "{} tail",
        "a".repeat(MODERATION_REPORT_EXPLANATION_MAX_CHARS - 1)
    );
    assert_eq!(
        normalize_explanation(&cut_at_space),
        "a".repeat(MODERATION_REPORT_EXPLANATION_MAX_CHARS - 1)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn long_explanation_is_bounded_on_the_wire() {
    let fixture = Fixture::configured(Mode::Accept);
    fixture
        .submit(
            &Keys::generate().public_key().to_hex(),
            ReportReason::Profanity,
            &"x".repeat(5_000),
            ModerationReportOrigin::Report,
        )
        .await
        .unwrap();
    let Unwrapped { rumor, .. } = unwrap_with(&fixture.moderation, &fixture.publisher.events()[0]);
    assert_eq!(
        rumor.content.chars().count(),
        MODERATION_REPORT_EXPLANATION_MAX_CHARS
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deployment_without_a_label_namespace_refuses_a_report_destination() {
    // Without the deployment's namespace a report would carry no report label
    // the operator's parser can match, so no destination is accepted. A blank
    // namespace set through the public field, skipping `with_deployment`, is
    // the same as none.
    for namespace in [None, Some("  ".to_owned())] {
        let dir = tempfile::tempdir().unwrap();
        let mut config = crate::MarmotAppConfig::white_noise();
        config.deployment.moderation_label_namespace = namespace.clone();
        let app = MarmotApp::with_relays_and_config(dir.path(), vec![APP_RELAY.into()], config);
        let error = app
            .set_moderation_report_config(Some(ModerationReportConfig {
                recipient_pubkey: Keys::generate().public_key().to_hex(),
                relays: vec![REPORT_RELAY.into()],
            }))
            .unwrap_err();
        assert!(
            matches!(error, AppError::InvalidModerationReportConfig(_)),
            "{namespace:?} -> {error:?}"
        );
        assert!(!app.moderation_reporting_available(), "{namespace:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn config_validation_rejects_the_whole_config() {
    let fixture = Fixture::unconfigured(Mode::Accept);
    let moderation = fixture.moderation.public_key();
    let config = |recipient: String, relays: &[&str]| ModerationReportConfig {
        recipient_pubkey: recipient,
        relays: relays.iter().map(|relay| (*relay).to_owned()).collect(),
    };
    let rejected = [
        config("not a key".into(), &[REPORT_RELAY]),
        config("ab".repeat(31), &[REPORT_RELAY]),
        // 32 bytes, but not an x coordinate on secp256k1.
        config("ff".repeat(32), &[REPORT_RELAY]),
        config(off_curve_npub(), &[REPORT_RELAY]),
        config(
            fixture.reporter.secret_key().to_bech32().unwrap(),
            &[REPORT_RELAY],
        ),
        config(moderation.to_hex(), &[]),
        // One unsafe, malformed or retired relay rejects the whole config.
        config(moderation.to_hex(), &[REPORT_RELAY, "ws://10.0.0.1"]),
        config(moderation.to_hex(), &[REPORT_RELAY, "wss://127.0.0.1"]),
        config(
            moderation.to_hex(),
            &[REPORT_RELAY, "ws://reports.example.com"],
        ),
        config(
            moderation.to_hex(),
            &[REPORT_RELAY, "https://reports.example.com"],
        ),
        config(moderation.to_hex(), &[REPORT_RELAY, "not a url"]),
        config(
            moderation.to_hex(),
            &[REPORT_RELAY, "wss://relay.nostr.band"],
        ),
    ];
    for config in rejected {
        // A previously valid config must not survive a rejected replacement.
        fixture
            .app
            .set_moderation_report_config(Some(ModerationReportConfig {
                recipient_pubkey: moderation.to_hex(),
                relays: vec![REPORT_RELAY.into()],
            }))
            .unwrap();
        assert!(fixture.app.moderation_reporting_available());
        let error = fixture
            .app
            .set_moderation_report_config(Some(config.clone()))
            .expect_err(&format!("{config:?} must be rejected"));
        assert!(
            matches!(error, AppError::InvalidModerationReportConfig(_)),
            "{config:?} -> {error:?}"
        );
        assert!(!fixture.app.moderation_reporting_available(), "{config:?}");
    }

    // npub recipients are normalized; duplicate relays collapse.
    fixture
        .app
        .set_moderation_report_config(Some(config(
            moderation.to_bech32().unwrap(),
            &[REPORT_RELAY, "wss://REPORTS.example.com", REPORT_RELAY],
        )))
        .unwrap();
    let validated = fixture.app.moderation_report_config().unwrap();
    assert_eq!(validated.recipient, moderation);
    assert_eq!(validated.relays.len(), 1);

    fixture.app.set_moderation_report_config(None).unwrap();
    assert!(!fixture.app.moderation_reporting_available());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn construction_time_config_is_adopted_or_rejected_whole() {
    let dir = tempfile::tempdir().unwrap();
    let moderation = Keys::generate().public_key();
    let valid = MarmotApp::with_relays_and_config(
        dir.path(),
        vec![APP_RELAY.into()],
        crate::MarmotAppConfig::white_noise().with_moderation_report_config(Some(
            ModerationReportConfig {
                recipient_pubkey: moderation.to_hex(),
                relays: vec![REPORT_RELAY.into()],
            },
        )),
    );
    assert!(valid.moderation_reporting_available());

    let invalid = MarmotApp::with_relays_and_config(
        dir.path(),
        vec![APP_RELAY.into()],
        crate::MarmotAppConfig::white_noise().with_moderation_report_config(Some(
            ModerationReportConfig {
                recipient_pubkey: moderation.to_hex(),
                relays: vec![REPORT_RELAY.into(), "ws://192.168.1.10".into()],
            },
        )),
    );
    assert!(!invalid.moderation_reporting_available());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unconfigured_reporting_is_a_typed_error_and_publishes_nothing() {
    let fixture = Fixture::unconfigured(Mode::Accept);
    let error = fixture
        .submit(
            &Keys::generate().public_key().to_hex(),
            ReportReason::Spam,
            "",
            ModerationReportOrigin::Report,
        )
        .await
        .unwrap_err();
    assert!(matches!(error, AppError::ModerationReportingNotConfigured));
    assert!(fixture.publisher.publishes().is_empty());
    assert!(fixture.pending().is_empty());
    assert_eq!(
        fixture
            .storage()
            .app_storage()
            .moderation_reports_created_since(0)
            .unwrap(),
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reports_go_only_to_the_configured_relays() {
    let fixture = Fixture::configured(Mode::Accept);
    fixture
        .submit(
            &Keys::generate().public_key().to_hex(),
            ReportReason::Illegal,
            "",
            ModerationReportOrigin::Report,
        )
        .await
        .unwrap();
    let publishes = fixture.publisher.publishes();
    assert_eq!(publishes.len(), 1);
    let mut endpoints = publishes[0]
        .0
        .iter()
        .map(|endpoint| endpoint.0.trim_end_matches('/').to_owned())
        .collect::<Vec<_>>();
    endpoints.sort();
    assert_eq!(endpoints, vec![SECOND_REPORT_RELAY, REPORT_RELAY]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_report_is_queued_and_published_on_retry() {
    let fixture = Fixture::configured(Mode::Refuse);
    let reported = Keys::generate().public_key();
    let outcome = fixture
        .submit(
            &reported.to_hex(),
            ReportReason::Malware,
            "a private explanation",
            ModerationReportOrigin::Report,
        )
        .await
        .unwrap();
    assert_eq!(outcome.status, ModerationReportStatus::AcceptedPending);

    // The queued row holds only ciphertext: no reported key, no explanation.
    let pending = fixture.pending();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].report_id, outcome.report_id);
    let stored = pending[0].event_json.clone().unwrap();
    assert!(!stored.contains(&reported.to_hex()));
    assert!(!stored.contains("a private explanation"));
    assert!(!stored.contains(&fixture.reporter.public_key().to_hex()));

    // Still refused: stays queued.
    let summary = fixture
        .app
        .retry_pending_moderation_reports("alice", None)
        .await
        .unwrap();
    assert_eq!(
        summary,
        ModerationReportRetrySummary {
            published: 0,
            pending: 1,
            abandoned: 0
        }
    );

    fixture.publisher.set_mode(Mode::Accept);
    let summary = fixture
        .app
        .retry_pending_moderation_reports("alice", None)
        .await
        .unwrap();
    assert_eq!(summary.published, 1);
    assert!(fixture.pending().is_empty());

    // Every attempt carried the same wrap; no new gift wrap was minted.
    let ids = fixture
        .publisher
        .events()
        .into_iter()
        .map(|event| event.id)
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(fixture.publisher.publishes().len(), 3);
    assert_eq!(ids.len(), 1);

    // Nothing left to retry.
    let summary = fixture
        .app
        .retry_pending_moderation_reports("alice", None)
        .await
        .unwrap();
    assert_eq!(summary, ModerationReportRetrySummary::default());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unacknowledged_publish_reports_completion_unknown_and_stays_queued() {
    let fixture = Fixture::configured(Mode::Unacknowledged);
    let outcome = fixture
        .submit(
            &Keys::generate().public_key().to_hex(),
            ReportReason::Nudity,
            "",
            ModerationReportOrigin::Report,
        )
        .await
        .unwrap();
    assert_eq!(outcome.status, ModerationReportStatus::CompletionUnknown);
    assert_eq!(fixture.pending().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeat_inside_the_window_returns_the_existing_outcome() {
    let fixture = Fixture::configured(Mode::Refuse);
    let reported = Keys::generate().public_key().to_hex();
    let now = unix_now_ms();
    let (first, repeated) = fixture.submit_at(&reported, now).await.unwrap();
    assert!(!repeated);
    let (second, repeated) = fixture
        .submit_at(&reported, now + 9 * 60 * 1000)
        .await
        .unwrap();
    assert!(repeated);
    assert_eq!(second, first);
    assert_eq!(
        fixture.publisher.publishes().len(),
        1,
        "no second gift wrap"
    );

    // The repeat reflects the current state once the queued report publishes.
    fixture.publisher.set_mode(Mode::Accept);
    fixture
        .app
        .retry_pending_moderation_reports("alice", None)
        .await
        .unwrap();
    let (third, repeated) = fixture
        .submit_at(&reported, now + 9 * 60 * 1000)
        .await
        .unwrap();
    assert!(repeated);
    assert_eq!(third.report_id, first.report_id);
    assert_eq!(third.status, ModerationReportStatus::Published);

    // A different reason is a different report; BlockAndReport for the same
    // (reported, reason) inside the window deduplicates with Report so no
    // duplicate identical wrap leaks the second action.
    let other_reason = fixture
        .submit(
            &reported,
            ReportReason::Illegal,
            "",
            ModerationReportOrigin::Report,
        )
        .await
        .unwrap();
    assert_ne!(other_reason.report_id, first.report_id);
    let publishes_before_block_origin = fixture.publisher.publishes().len();
    let other_origin = fixture
        .submit(
            &reported,
            ReportReason::Spam,
            "",
            ModerationReportOrigin::BlockAndReport,
        )
        .await
        .unwrap();
    assert_eq!(other_origin.report_id, first.report_id);
    assert_eq!(other_origin.status, ModerationReportStatus::Published);
    assert_eq!(
        fixture.publisher.publishes().len(),
        publishes_before_block_origin,
        "BlockAndReport after Report for the same reason must not publish a second wrap"
    );

    // After the window the same report is new again.
    let (later, repeated) = fixture
        .submit_at(&reported, now + 11 * 60 * 1000)
        .await
        .unwrap();
    assert!(!repeated);
    assert_ne!(later.report_id, first.report_id);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_rate_limit_caps_reports_per_account() {
    let fixture = Fixture::configured(Mode::Accept);
    let now = unix_now_ms();
    for _ in 0..MODERATION_REPORT_RATE_LIMIT {
        fixture
            .submit_at(&Keys::generate().public_key().to_hex(), now)
            .await
            .unwrap();
    }
    let error = fixture
        .submit_at(&Keys::generate().public_key().to_hex(), now)
        .await
        .unwrap_err();
    assert!(matches!(error, AppError::ModerationReportRateLimited));
    assert_eq!(
        fixture.publisher.publishes().len() as u64,
        MODERATION_REPORT_RATE_LIMIT
    );
    // An idempotent repeat is not a new report and is not limited.
    // The window slides.
    let (_, repeated) = fixture
        .submit_at(
            &Keys::generate().public_key().to_hex(),
            now + 61 * 60 * 1000,
        )
        .await
        .unwrap();
    assert!(!repeated);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reporting_yourself_or_an_invalid_key_is_rejected() {
    let fixture = Fixture::configured(Mode::Accept);
    let own = fixture.reporter.public_key();
    for reported in [own.to_hex(), own.to_bech32().unwrap()] {
        let error = fixture
            .submit(
                &reported,
                ReportReason::Spam,
                "",
                ModerationReportOrigin::Report,
            )
            .await
            .unwrap_err();
        assert!(matches!(error, AppError::CannotReportSelf), "{error:?}");
    }
    let nprofile = nostr::nips::nip19::Nip19Profile::new(Keys::generate().public_key(), [])
        .to_bech32()
        .unwrap();
    for reported in [
        "".to_owned(),
        "nope".to_owned(),
        "ab".repeat(31),
        "zz".repeat(32),
        "ff".repeat(32),
        off_curve_npub(),
        nprofile,
        fixture.reporter.secret_key().to_bech32().unwrap(),
    ] {
        let error = fixture
            .submit(
                &reported,
                ReportReason::Spam,
                "",
                ModerationReportOrigin::Report,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(error, AppError::InvalidReportedPublicKey),
            "{reported}: {error:?}"
        );
    }
    assert!(fixture.publisher.publishes().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_out_account_cannot_report() {
    let fixture = Fixture::configured(Mode::Accept);
    fixture
        .app
        .account_home()
        .set_account_signed_out("alice", true)
        .unwrap();
    let error = fixture
        .submit(
            &Keys::generate().public_key().to_hex(),
            ReportReason::Spam,
            "",
            ModerationReportOrigin::Report,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            AppError::AccountHome(AccountHomeError::SecretNotFound(_))
        ),
        "{error:?}"
    );
    assert!(fixture.publisher.publishes().is_empty());
}

/// A device its device group unlinked publishes no report for the account,
/// neither a new one nor one already queued, even before its account record
/// says signed out, as when that mark failed. Reports go out through an
/// anonymous publisher, so the account's publish stop is checked there
/// (mdk#2628 D67).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unlinked_account_publishes_no_report() {
    let fixture = Fixture::configured(Mode::Refuse);
    fixture
        .submit(
            &Keys::generate().public_key().to_hex(),
            ReportReason::Spam,
            "",
            ModerationReportOrigin::Report,
        )
        .await
        .unwrap();
    let attempts = fixture.publisher.publishes().len();
    let account_id_hex = fixture
        .app
        .account_home()
        .account("alice")
        .unwrap()
        .account_id_hex;
    fixture
        .app
        .stop_unlinked_account_publishing(&account_id_hex);
    fixture.publisher.set_mode(Mode::Accept);

    let outcome = fixture
        .submit(
            &Keys::generate().public_key().to_hex(),
            ReportReason::Spam,
            "",
            ModerationReportOrigin::Report,
        )
        .await
        .unwrap();
    assert_eq!(outcome.status, ModerationReportStatus::AcceptedPending);
    let summary = fixture
        .app
        .retry_pending_moderation_reports("alice", None)
        .await
        .unwrap();
    assert_eq!(summary.published, 0);
    assert_eq!(fixture.pending().len(), 2);
    assert_eq!(
        fixture.publisher.publishes().len(),
        attempts,
        "nothing reaches a relay"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn purge_cancels_an_in_flight_publish_and_removes_queued_reports() {
    let fixture = Arc::new(Fixture::configured(Mode::Refuse));
    fixture
        .submit(
            &Keys::generate().public_key().to_hex(),
            ReportReason::Spam,
            "",
            ModerationReportOrigin::Report,
        )
        .await
        .unwrap();
    assert_eq!(fixture.pending().len(), 1);

    fixture.publisher.set_mode(Mode::Hang);
    let submitting = {
        let fixture = fixture.clone();
        tokio::spawn(async move {
            fixture
                .submit(
                    &Keys::generate().public_key().to_hex(),
                    ReportReason::Illegal,
                    "",
                    ModerationReportOrigin::Report,
                )
                .await
        })
    };
    fixture.publisher.started.notified().await;
    while fixture.publisher.hung.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    let removed = fixture.app.purge_moderation_reports("alice").await.unwrap();
    assert_eq!(removed, 2);
    let error = submitting.await.unwrap().unwrap_err();
    assert!(matches!(
        error,
        AppError::AccountHome(AccountHomeError::SecretNotFound(_))
    ));
    assert!(fixture.pending().is_empty());
    assert_eq!(
        fixture
            .storage()
            .app_storage()
            .moderation_reports_created_since(0)
            .unwrap(),
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_retry_pass_blocks_neither_new_reports_nor_purge() {
    let fixture = Arc::new(Fixture::configured(Mode::Refuse));
    fixture
        .submit(
            &Keys::generate().public_key().to_hex(),
            ReportReason::Spam,
            "",
            ModerationReportOrigin::Report,
        )
        .await
        .unwrap();
    fixture.publisher.set_mode(Mode::Accept);
    fixture.publisher.hang_next.store(true, Ordering::SeqCst);
    let retry = {
        let fixture = fixture.clone();
        tokio::spawn(async move {
            fixture
                .app
                .retry_pending_moderation_reports("alice", None)
                .await
        })
    };
    while fixture.publisher.hung.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }

    // A new report publishes while the retry pass is stuck on a relay.
    let outcome = tokio::time::timeout(
        Duration::from_secs(5),
        fixture.submit(
            &Keys::generate().public_key().to_hex(),
            ReportReason::Illegal,
            "",
            ModerationReportOrigin::Report,
        ),
    )
    .await
    .expect("submission is not blocked by a stalled retry")
    .unwrap();
    assert_eq!(outcome.status, ModerationReportStatus::Published);

    // An overlapping retry pass is skipped instead of double-publishing.
    let overlapping = fixture
        .app
        .retry_pending_moderation_reports("alice", None)
        .await
        .unwrap();
    assert_eq!(overlapping, ModerationReportRetrySummary::default());

    // Purge does not wait for the stalled publish, and stops the pass.
    tokio::time::timeout(
        Duration::from_secs(5),
        fixture.app.purge_moderation_reports("alice"),
    )
    .await
    .expect("purge is not blocked by a stalled retry")
    .unwrap();
    let summary = retry.await.unwrap().unwrap();
    assert_eq!(summary.published, 0);
    assert!(fixture.pending().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_teardown_fence_closes_admission_until_the_sign_out_commits() {
    let fixture = Fixture::configured(Mode::Accept);
    let (fence, purged) = fixture.app.fence_moderation_reports("alice").await;
    assert_eq!(purged.unwrap(), 0);

    // The account is still signed in, but a report arriving mid-teardown is refused.
    let error = fixture
        .submit(
            &Keys::generate().public_key().to_hex(),
            ReportReason::Spam,
            "",
            ModerationReportOrigin::Report,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            AppError::AccountHome(AccountHomeError::SecretNotFound(_))
        ),
        "{error:?}"
    );
    assert_eq!(
        fixture
            .storage()
            .app_storage()
            .moderation_reports_created_since(0)
            .unwrap(),
        0
    );

    // A retry pass during teardown publishes nothing, even a row staged meanwhile.
    fixture
        .storage()
        .app_storage()
        .stage_moderation_report(&ModerationReportOutboxEntry {
            report_id: "a".repeat(32),
            dedupe_key: "d".repeat(64),
            recipient_pubkey_hex: fixture.moderation.public_key().to_hex(),
            outcome: ModerationReportOutboxOutcome::AcceptedPending,
            event_json: Some("{}".into()),
            created_at_ms: unix_now_ms(),
            attempts: 0,
        })
        .unwrap();
    let summary = fixture
        .app
        .retry_pending_moderation_reports("alice", None)
        .await
        .unwrap();
    assert_eq!(summary, ModerationReportRetrySummary::default());
    assert!(fixture.publisher.publishes().is_empty());

    // Once the sign-out commits, dropping the fence does not reopen admission.
    fixture
        .app
        .account_home()
        .set_account_signed_out("alice", true)
        .unwrap();
    drop(fence);
    let error = fixture
        .submit(
            &Keys::generate().public_key().to_hex(),
            ReportReason::Spam,
            "",
            ModerationReportOrigin::Report,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            AppError::AccountHome(AccountHomeError::SecretNotFound(_))
        ),
        "{error:?}"
    );
    assert!(fixture.publisher.publishes().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_teardown_reopens_admission_when_its_fence_drops() {
    let fixture = Fixture::configured(Mode::Accept);
    let (fence, _) = fixture.app.fence_moderation_reports("alice").await;
    drop(fence);
    let outcome = fixture
        .submit(
            &Keys::generate().public_key().to_hex(),
            ReportReason::Spam,
            "",
            ModerationReportOrigin::Report,
        )
        .await
        .unwrap();
    assert_eq!(outcome.status, ModerationReportStatus::Published);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unacknowledged_report_stays_unknown_after_an_offline_retry() {
    let fixture = Fixture::configured(Mode::Unacknowledged);
    let reported = Keys::generate().public_key().to_hex();
    let now = unix_now_ms();
    let (first, _) = fixture.submit_at(&reported, now).await.unwrap();
    assert_eq!(first.status, ModerationReportStatus::CompletionUnknown);

    fixture.publisher.set_mode(Mode::Refuse);
    let summary = fixture
        .app
        .retry_pending_moderation_reports("alice", None)
        .await
        .unwrap();
    assert_eq!(summary.pending, 1);

    // The original wrap may already have reached the operator.
    let (repeat, repeated) = fixture.submit_at(&reported, now + 60_000).await.unwrap();
    assert!(repeated);
    assert_eq!(repeat.status, ModerationReportStatus::CompletionUnknown);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reports_that_keep_failing_do_not_starve_newer_ones() {
    let fixture = Fixture::configured(Mode::Refuse);
    let now = unix_now_ms();
    // A full batch of older reports, outside the current rate window...
    for _ in 0..RETRY_BATCH_LIMIT {
        fixture
            .submit_at(
                &Keys::generate().public_key().to_hex(),
                now - 2 * 60 * 60 * 1000,
            )
            .await
            .unwrap();
    }
    // ...and newer ones queued after them.
    for _ in 0..3 {
        fixture
            .submit_at(
                &Keys::generate().public_key().to_hex(),
                now - 30 * 60 * 1000,
            )
            .await
            .unwrap();
    }
    assert_eq!(fixture.pending().len(), RETRY_BATCH_LIMIT + 3);
    // The relay keeps refusing the older wraps but accepts the newer ones.
    {
        let events = fixture.publisher.events();
        let mut refused = fixture.publisher.refused_ids.lock().unwrap();
        for event in &events[..RETRY_BATCH_LIMIT] {
            refused.insert(event.id.clone());
        }
    }
    fixture.publisher.set_mode(Mode::Accept);

    let first = fixture
        .app
        .retry_pending_moderation_reports("alice", None)
        .await
        .unwrap();
    let second = fixture
        .app
        .retry_pending_moderation_reports("alice", None)
        .await
        .unwrap();
    assert_eq!(
        first.published + second.published,
        3,
        "{first:?} {second:?}"
    );
    assert_eq!(fixture.pending().len(), RETRY_BATCH_LIMIT);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dedupe_is_scoped_to_the_configured_recipient() {
    for queued in [true, false] {
        let fixture = Fixture::configured(if queued { Mode::Refuse } else { Mode::Accept });
        let reported = Keys::generate().public_key().to_hex();
        let now = unix_now_ms();
        let (first, _) = fixture.submit_at(&reported, now).await.unwrap();

        let rotated = Keys::generate();
        fixture
            .app
            .set_moderation_report_config(Some(ModerationReportConfig {
                recipient_pubkey: rotated.public_key().to_hex(),
                relays: vec![REPORT_RELAY.into()],
            }))
            .unwrap();
        fixture.publisher.set_mode(Mode::Accept);
        let (second, repeated) = fixture.submit_at(&reported, now + 60_000).await.unwrap();
        assert!(!repeated, "queued={queued}: a new key gets its own report");
        assert_ne!(second.report_id, first.report_id);
        assert_eq!(second.status, ModerationReportStatus::Published);
        let events = fixture.publisher.events();
        let latest = events.last().unwrap();
        assert_eq!(
            latest.tags,
            vec![vec!["p".to_owned(), rotated.public_key().to_hex()]]
        );
        assert!(
            UnwrappedGift::from_gift_wrap(&rotated, &latest.to_verified_nostr_event().unwrap())
                .is_ok()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retry_pass_skips_a_report_that_is_still_publishing() {
    let fixture = Arc::new(Fixture::configured(Mode::Accept));
    fixture.publisher.hang_next.store(true, Ordering::SeqCst);
    let submitting = {
        let fixture = fixture.clone();
        tokio::spawn(async move {
            fixture
                .submit(
                    &Keys::generate().public_key().to_hex(),
                    ReportReason::Spam,
                    "",
                    ModerationReportOrigin::Report,
                )
                .await
        })
    };
    while fixture.publisher.hung.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    let summary = fixture
        .app
        .retry_pending_moderation_reports("alice", None)
        .await
        .unwrap();
    assert_eq!(summary.published, 0);
    assert_eq!(summary.pending, 1);
    assert_eq!(
        fixture.publisher.publishes().len(),
        1,
        "no second publish of a live attempt"
    );
    submitting.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_stop_leaves_the_report_queued_for_retry() {
    let fixture = Fixture::configured(Mode::Hang);
    let (stop, stopping) = watch::channel(false);
    let reported = Keys::generate().public_key().to_hex();
    let submit = fixture.app.submit_moderation_report(
        "alice",
        &reported,
        ReportReason::Spam,
        "",
        ModerationReportOrigin::Report,
        Some(stopping),
    );
    let stopper = async {
        fixture.publisher.started.notified().await;
        stop.send(true).unwrap();
    };
    let (outcome, ()) = tokio::join!(submit, stopper);
    let outcome = outcome.unwrap();
    // The wrap may already have reached a relay that never acknowledged it.
    assert_eq!(outcome.status, ModerationReportStatus::CompletionUnknown);
    let pending = fixture.pending();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].report_id, outcome.report_id);
    assert_eq!(
        pending[0].outcome,
        ModerationReportOutboxOutcome::CompletionUnknown
    );

    // An offline retry cannot downgrade the interrupted attempt to pending.
    fixture.publisher.set_mode(Mode::Refuse);
    fixture
        .app
        .retry_pending_moderation_reports("alice", None)
        .await
        .unwrap();
    let (repeat, repeated) = fixture
        .app
        .submit_moderation_report_at(
            "alice",
            &reported,
            ReportReason::Spam,
            "",
            None,
            unix_now_ms(),
        )
        .await
        .unwrap();
    assert!(repeated);
    assert_eq!(repeat.status, ModerationReportStatus::CompletionUnknown);

    fixture.publisher.set_mode(Mode::Accept);
    let summary = fixture
        .app
        .retry_pending_moderation_reports("alice", None)
        .await
        .unwrap();
    assert_eq!(summary.published, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_reports_are_dropped_not_redirected_when_the_recipient_changes() {
    let fixture = Fixture::configured(Mode::Refuse);
    fixture
        .submit(
            &Keys::generate().public_key().to_hex(),
            ReportReason::Spam,
            "",
            ModerationReportOrigin::Report,
        )
        .await
        .unwrap();
    fixture
        .app
        .set_moderation_report_config(Some(ModerationReportConfig {
            recipient_pubkey: Keys::generate().public_key().to_hex(),
            relays: vec![REPORT_RELAY.into()],
        }))
        .unwrap();
    fixture.publisher.set_mode(Mode::Accept);
    let summary = fixture
        .app
        .retry_pending_moderation_reports("alice", None)
        .await
        .unwrap();
    assert_eq!(
        summary,
        ModerationReportRetrySummary {
            published: 0,
            pending: 0,
            abandoned: 1
        }
    );
    assert_eq!(fixture.publisher.publishes().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retry_without_configuration_keeps_reports_queued() {
    let fixture = Fixture::configured(Mode::Refuse);
    fixture
        .submit(
            &Keys::generate().public_key().to_hex(),
            ReportReason::Spam,
            "",
            ModerationReportOrigin::Report,
        )
        .await
        .unwrap();
    fixture.app.set_moderation_report_config(None).unwrap();
    let summary = fixture
        .app
        .retry_pending_moderation_reports("alice", None)
        .await
        .unwrap();
    assert_eq!(summary.pending, 1);
    assert_eq!(fixture.publisher.publishes().len(), 1);
}

mod runtime {
    use super::*;
    use crate::runtime::{AccountSetupRequest, SignOutOptions};
    use crate::tests::{MemberResolutionDirectoryFetcher, ScriptedPushRelayClient};
    use crate::{MarmotAppRuntime, MarmotRelayPlane};

    const DIRECTORY: &str = "wss://directory.example";

    struct RuntimeFixture {
        _dir: tempfile::TempDir,
        app: MarmotApp,
        runtime: MarmotAppRuntime,
        account_id: String,
        label: String,
        publisher: Arc<RecordingPublisher>,
    }

    async fn runtime_fixture(mode: Mode) -> RuntimeFixture {
        let dir = tempfile::tempdir().unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
        let mut app = MarmotApp::with_relay(dir.path(), DIRECTORY);
        app.inner_mut().relay_plane = MarmotRelayPlane::new_with_directory_fetcher_for_test(
            Some(Duration::from_secs(120)),
            relay.clone(),
            fetcher,
            false,
        );
        let app = app.with_test_relay_client(relay);
        let publisher = RecordingPublisher::new(mode);
        app.install_moderation_report_publisher_for_test(publisher.clone());
        app.set_moderation_report_config(Some(ModerationReportConfig {
            recipient_pubkey: Keys::generate().public_key().to_hex(),
            relays: vec![REPORT_RELAY.into()],
        }))
        .unwrap();
        let runtime = MarmotAppRuntime::new(app.clone());
        runtime.start().await.unwrap();
        let account = runtime
            .create_identity(AccountSetupRequest {
                default_relays: vec![TransportEndpoint(DIRECTORY.into())],
                bootstrap_relays: vec![TransportEndpoint(DIRECTORY.into())],
                publish_initial_key_package: false,
                ..AccountSetupRequest::default()
            })
            .await
            .unwrap()
            .account;
        RuntimeFixture {
            _dir: dir,
            app,
            runtime,
            account_id: account.account_id_hex,
            label: account.label,
            publisher,
        }
    }

    impl RuntimeFixture {
        async fn queue_one(&self) -> ModerationReportOutcome {
            let outcome = self
                .runtime
                .submit_moderation_report(
                    &self.account_id,
                    &Keys::generate().public_key().to_hex(),
                    ReportReason::Spam,
                    "explanation",
                    ModerationReportOrigin::BlockAndReport,
                )
                .await
                .unwrap();
            assert_eq!(outcome.status, ModerationReportStatus::AcceptedPending);
            outcome
        }

        fn pending_count(&self) -> usize {
            self.app
                .account_storage(&self.label)
                .unwrap()
                .app_storage()
                .pending_moderation_reports(100)
                .unwrap()
                .len()
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn catch_up_retries_queued_reports_in_the_background() {
        let fixture = runtime_fixture(Mode::Refuse).await;
        assert!(fixture.runtime.moderation_reporting_available());
        fixture.queue_one().await;
        fixture.publisher.set_mode(Mode::Accept);
        let _ = fixture.runtime.catch_up_accounts().await;
        tokio::time::timeout(Duration::from_secs(10), async {
            while fixture.pending_count() > 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("catch-up published the queued report");
        assert_eq!(fixture.publisher.publishes().len(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pre_fix_queued_wrap_is_abandoned_on_reopen_and_catch_up() {
        let dir = tempfile::tempdir().unwrap();
        let moderation = Keys::generate();
        let moderation_hex = moderation.public_key().to_hex();
        let make_app = |mode: Mode| {
            let relay = Arc::new(ScriptedPushRelayClient::default());
            let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
            let mut app = MarmotApp::with_relay(dir.path(), DIRECTORY);
            app.inner_mut().relay_plane = MarmotRelayPlane::new_with_directory_fetcher_for_test(
                Some(Duration::from_secs(120)),
                relay.clone(),
                fetcher,
                false,
            );
            let app = app.with_test_relay_client(relay);
            let publisher = RecordingPublisher::new(mode);
            app.install_moderation_report_publisher_for_test(publisher.clone());
            app.set_moderation_report_config(Some(ModerationReportConfig {
                recipient_pubkey: moderation_hex.clone(),
                relays: vec![REPORT_RELAY.into()],
            }))
            .unwrap();
            (app, publisher)
        };

        // Seed an account database directly (no running worker) with two
        // pre-upgrade bare `NostrTransportEvent` rows: one legacy "block" wrap
        // and one legacy plain "report" wrap.
        let reporter_keys = Keys::generate();
        let reported_block = Keys::generate().public_key();
        let reported_resubmit = Keys::generate().public_key();

        let make_legacy_wrap = |reported: PublicKey, label: &'static str| {
            let reporter_keys = reporter_keys.clone();
            let moderation_pk = moderation.public_key();
            async move {
                let tags = [
                    vec!["p".to_owned(), reported.to_hex(), "spam".to_owned()],
                    vec!["L".to_owned(), "chat.whitenoise.report".to_owned()],
                    vec![
                        "l".to_owned(),
                        label.to_owned(),
                        "chat.whitenoise.report".to_owned(),
                    ],
                ]
                .into_iter()
                .map(|tag| Tag::parse(tag).unwrap());
                let rumor = EventBuilder::new(Kind::from(NIP56_REPORT_KIND), "pre-fix")
                    .tags(tags)
                    .finalize_unsigned(reporter_keys.public_key());
                let wrap = transport_nostr_peeler::gift_wrap_rumor(
                    Arc::new(reporter_keys),
                    moderation_pk,
                    rumor,
                )
                .await
                .unwrap();
                let event = NostrTransportEvent::from_nostr_event(&wrap).unwrap();
                serde_json::to_string(&event).unwrap()
            }
        };

        let legacy_block_json = make_legacy_wrap(reported_block, "block").await;
        let legacy_resubmit_json = make_legacy_wrap(reported_resubmit, "report").await;
        let now_ms = unix_now_ms();
        let legacy_block_id = "1".repeat(32);
        let legacy_resubmit_id = "2".repeat(32);
        {
            let (seed_app, _) = make_app(Mode::Refuse);
            seed_app
                .account_home()
                .import_account("alice", &reporter_keys.secret_key().to_secret_hex())
                .unwrap();
            let storage = seed_app.account_storage("alice").unwrap();
            storage
                .app_storage()
                .stage_moderation_report(&ModerationReportOutboxEntry {
                    report_id: legacy_block_id.clone(),
                    dedupe_key: "b".repeat(64),
                    recipient_pubkey_hex: moderation_hex.clone(),
                    outcome: ModerationReportOutboxOutcome::AcceptedPending,
                    event_json: Some(legacy_block_json),
                    created_at_ms: now_ms,
                    attempts: 0,
                })
                .unwrap();
            storage
                .app_storage()
                .stage_moderation_report(&ModerationReportOutboxEntry {
                    report_id: legacy_resubmit_id.clone(),
                    dedupe_key: dedupe_key(
                        &moderation.public_key(),
                        &reported_resubmit,
                        ReportReason::Spam,
                    ),
                    recipient_pubkey_hex: moderation_hex.clone(),
                    outcome: ModerationReportOutboxOutcome::AcceptedPending,
                    event_json: Some(legacy_resubmit_json),
                    created_at_ms: now_ms,
                    attempts: 0,
                })
                .unwrap();
            drop(storage);
            seed_app.close_storage().unwrap();
        }

        // Reopen storage on the upgraded build and verify:
        // 1) Resubmitting before catch-up replaces the doomed pre-fix wrap with a fresh safe wrap.
        // 2) Catch-up abandons the remaining pre-fix "block" wrap without ever publishing it.
        let (reopened_app, reopened_publisher) = make_app(Mode::Accept);
        let reopened_runtime = MarmotAppRuntime::new(reopened_app.clone());
        reopened_runtime.start().await.unwrap();

        let fresh = reopened_runtime
            .submit_moderation_report(
                "alice",
                &reported_resubmit.to_hex(),
                ReportReason::Spam,
                "post-upgrade",
                ModerationReportOrigin::BlockAndReport,
            )
            .await
            .unwrap();
        assert_eq!(fresh.status, ModerationReportStatus::Published);
        assert_ne!(
            fresh.report_id, legacy_resubmit_id,
            "resubmission must replace doomed pre-fix queued row instead of deduplicating against it"
        );

        let _ = reopened_runtime.catch_up_accounts().await;
        tokio::time::timeout(Duration::from_secs(10), async {
            while !reopened_app
                .account_storage("alice")
                .unwrap()
                .app_storage()
                .pending_moderation_reports(100)
                .unwrap()
                .is_empty()
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("catch-up abandoned the legacy pre-fix wrap");

        let events = reopened_publisher.events();
        assert_eq!(
            events.len(),
            1,
            "pre-fix queued block wrap must be abandoned and never published"
        );
        let Unwrapped { rumor, .. } = unwrap_with(&moderation, &events[0]);
        assert_eq!(rumor.content, "post-upgrade");
        assert_eq!(
            tags(&rumor)[2],
            vec!["l", "report", "chat.whitenoise.report"]
        );
        assert_eq!(
            tags(&rumor)[0],
            vec![
                "p".to_owned(),
                reported_resubmit.to_hex(),
                "spam".to_owned()
            ]
        );

        // Also confirm direct retry counts an unversioned legacy wrap as abandoned.
        let legacy_direct_json = make_legacy_wrap(reported_block, "block").await;
        reopened_app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .stage_moderation_report(&ModerationReportOutboxEntry {
                report_id: "3".repeat(32),
                dedupe_key: "c".repeat(64),
                recipient_pubkey_hex: moderation_hex,
                outcome: ModerationReportOutboxOutcome::AcceptedPending,
                event_json: Some(legacy_direct_json),
                created_at_ms: now_ms,
                attempts: 0,
            })
            .unwrap();
        let summary = reopened_app
            .retry_pending_moderation_reports("alice", None)
            .await
            .unwrap();
        assert_eq!(
            summary,
            ModerationReportRetrySummary {
                published: 0,
                pending: 0,
                abandoned: 1
            }
        );
        assert_eq!(reopened_publisher.events().len(), 1);
        reopened_runtime.shutdown_and_close().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sign_out_purges_the_accounts_queued_reports() {
        let fixture = runtime_fixture(Mode::Refuse).await;
        fixture.queue_one().await;
        assert_eq!(fixture.pending_count(), 1);
        fixture
            .runtime
            .sign_out(
                &fixture.account_id,
                SignOutOptions {
                    delete_key_packages: false,
                },
            )
            .await
            .unwrap();
        assert_eq!(fixture.pending_count(), 0);
        assert_eq!(
            fixture
                .app
                .account_storage(&fixture.label)
                .unwrap()
                .app_storage()
                .moderation_reports_created_since(0)
                .unwrap(),
            0
        );
        // A signed-out account neither reports nor retries.
        let error = fixture
            .runtime
            .submit_moderation_report(
                &fixture.account_id,
                &Keys::generate().public_key().to_hex(),
                ReportReason::Spam,
                "",
                ModerationReportOrigin::Report,
            )
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            AppError::AccountHome(AccountHomeError::SecretNotFound(_))
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_account_removal_stops_an_in_flight_report() {
        let fixture = Arc::new(runtime_fixture(Mode::Hang).await);
        let submitting = {
            let fixture = fixture.clone();
            tokio::spawn(async move {
                fixture
                    .runtime
                    .submit_moderation_report(
                        &fixture.account_id,
                        &Keys::generate().public_key().to_hex(),
                        ReportReason::Spam,
                        "",
                        ModerationReportOrigin::Report,
                    )
                    .await
            })
        };
        while fixture.publisher.hung.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        fixture
            .runtime
            .accounts()
            .remove_account(&fixture.account_id)
            .await
            .unwrap();
        let error = tokio::time::timeout(Duration::from_secs(10), submitting)
            .await
            .expect("removal stops the in-flight report")
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(
                error,
                AppError::AccountHome(AccountHomeError::SecretNotFound(_))
            ),
            "{error:?}"
        );
        assert_eq!(fixture.publisher.publishes().len(), 1);
        assert!(
            fixture
                .app
                .account_home()
                .account(&fixture.account_id)
                .is_err()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_deactivation_purges_queued_reports() {
        let fixture = runtime_fixture(Mode::Refuse).await;
        fixture.queue_one().await;
        fixture
            .runtime
            .accounts()
            .deactivate_account(&fixture.account_id)
            .await
            .unwrap();
        assert_eq!(fixture.pending_count(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_purge_is_reported_by_deactivation_and_sign_out() {
        let fixture = runtime_fixture(Mode::Refuse).await;
        fixture.queue_one().await;
        fixture.app.fail_next_moderation_report_purge_for_test();
        let error = fixture
            .runtime
            .accounts()
            .deactivate_account(&fixture.account_id)
            .await
            .unwrap_err();
        assert!(matches!(error, AppError::Storage(_)), "{error:?}");
        // The sign-out itself still committed.
        assert!(
            fixture
                .app
                .account_home()
                .account(&fixture.account_id)
                .unwrap()
                .signed_out
        );

        let fixture = runtime_fixture(Mode::Refuse).await;
        fixture.queue_one().await;
        fixture.app.fail_next_moderation_report_purge_for_test();
        let outcome = fixture
            .runtime
            .sign_out(
                &fixture.account_id,
                SignOutOptions {
                    delete_key_packages: false,
                },
            )
            .await
            .unwrap();
        assert!(!outcome.local_cleanup.completed);
        assert!(outcome.local_cleanup.reason.is_some());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wipe_removes_the_accounts_queued_reports() {
        let fixture = runtime_fixture(Mode::Refuse).await;
        fixture.queue_one().await;
        let outcome = fixture
            .runtime
            .sign_out_and_wipe(&fixture.account_id)
            .await
            .unwrap();
        assert!(outcome.local_cleanup.completed);
        assert!(
            fixture
                .app
                .account_home()
                .account(&fixture.account_id)
                .is_err()
        );
        // Nothing left to retry after the account is gone.
        fixture.publisher.set_mode(Mode::Accept);
        let _ = fixture.runtime.catch_up_accounts().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(fixture.publisher.publishes().len(), 1);
    }

    /// `deactivate_account` must acquire the generated-setup fence BEFORE the
    /// moderation-report fence, matching `remove_account` so concurrent
    /// teardowns cannot invert lock order (mdk#3801).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deactivate_account_fences_generated_setup_before_moderation_reports() {
        let fixture = runtime_fixture(Mode::Refuse).await;
        let slot = fixture.app.inner.moderation_reports.slot(&fixture.label);
        let work_guard = slot.work.lock().await;
        let accounts = fixture.runtime.accounts();
        let deactivate = accounts.deactivate_account(&fixture.account_id);
        tokio::pin!(deactivate);
        assert!(
            futures::poll!(deactivate.as_mut()).is_pending(),
            "deactivation must wait for in-flight moderation-report work"
        );
        assert!(
            fixture
                .runtime
                .generated_setup_fenced_for_test(&fixture.account_id),
            "generated-setup fence must be acquired before moderation-report fence"
        );
        drop(work_guard);
        tokio::time::timeout(Duration::from_secs(5), deactivate)
            .await
            .expect("deactivation completes once moderation-report work finishes")
            .unwrap();
        fixture.runtime.shutdown_and_close().await.unwrap();
    }

    /// A rejected `reset_incomplete_account_setup` must preserve the live
    /// account's queued moderation reports (mdk#3801).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejected_reset_incomplete_account_setup_preserves_moderation_reports() {
        let fixture = runtime_fixture(Mode::Refuse).await;
        fixture.queue_one().await;
        assert_eq!(fixture.pending_count(), 1);
        let secret = fixture
            .app
            .account_home()
            .load_signing_keys(&fixture.label)
            .unwrap()
            .secret_key()
            .to_secret_hex();
        let error = fixture
            .runtime
            .reset_incomplete_account_setup(&secret, true)
            .await
            .unwrap_err();
        assert!(
            matches!(
                error,
                AppError::AccountSetupResetNotApplicable
                    | AppError::AccountSetupRetryRequired
                    | AppError::AccountSetupKeyPackageRecoveryAvailable
            ),
            "unexpected error for active account reset: {error:?}"
        );
        assert_eq!(
            fixture.pending_count(),
            1,
            "a rejected setup reset must not purge queued moderation reports"
        );
        fixture.runtime.shutdown_and_close().await.unwrap();
    }

    /// A `reset_incomplete_account_setup` that passes the non-DB preflight and
    /// is then rejected by the storage check under the worker transaction must
    /// also preserve the account's queued moderation reports (mdk#3801).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejected_storage_check_reset_incomplete_account_setup_preserves_moderation_reports() {
        let fixture = runtime_fixture(Mode::Refuse).await;
        fixture.queue_one().await;
        assert_eq!(fixture.pending_count(), 1);
        // Set up an ambiguous legacy account that passes non-DB preflight
        // (cutover replacement pending, no setup journal, no JSON record file)
        // but fails the second-stage SQLite check because a KeyPackage
        // lifecycle row exists in storage.
        crate::tests::account_database_from_an_older_build(&fixture.app, &fixture.label);
        fixture
            .app
            .ensure_strict_cutover_replacement_intent_before_session_open(&fixture.label)
            .unwrap();
        let record_path = fixture.app.key_package_record_path(&fixture.label);
        if record_path.exists() {
            std::fs::remove_file(&record_path).unwrap();
        }
        let storage = fixture.app.account_storage(&fixture.label).unwrap();
        cgka_traits::MaintenanceStorage::put_key_package_lifecycle(
            &storage,
            cgka_traits::DEFAULT_CIPHERSUITE_ID,
            &cgka_traits::KeyPackageLifecycleState::slot_only("stored-slot".into()),
        )
        .unwrap();
        let secret = fixture
            .app
            .account_home()
            .load_signing_keys(&fixture.label)
            .unwrap()
            .secret_key()
            .to_secret_hex();
        let error = fixture
            .runtime
            .reset_incomplete_account_setup(&secret, true)
            .await
            .unwrap_err();
        assert!(
            matches!(error, AppError::AccountSetupKeyPackageRecoveryAvailable),
            "expected storage-stage AccountSetupKeyPackageRecoveryAvailable, got {error:?}"
        );
        assert_eq!(
            fixture.pending_count(),
            1,
            "a storage-rejected setup reset must preserve queued moderation reports"
        );
        fixture.runtime.shutdown_and_close().await.unwrap();
    }
}
