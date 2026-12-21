//! Public event previews over a real `MarmotApp`: its runtime, relay plane and
//! per-account caches. The directory's own preview tests stay with previews.

use cgka_traits::TransportEndpoint;
use marmot_account::AccountHome;
use nostr::event::Event;
use nostr::nips::nip01::Coordinate;
use nostr::nips::nip19::{Nip19Coordinate, Nip19Event, ToBech32};
use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, RelayUrl, Tag, Timestamp};
use nostr_sdk::local_relay::{LocalRelay, MockRelay, QueryPolicy, QueryPolicyResult};
use nostr_sdk::prelude::{Client, Filter};
use tokio::sync::mpsc;

use crate::{AppError, MarmotApp, MarmotAppConfig, MarmotDeployment};
use nostr_directory::{
    AccountRelayListStatus, EVENT_DELETION_QUERY_LIMIT, MAX_PUBLIC_EVENT_REFERENCES,
    PublicEventPreview, PublicEventPreviewRead,
};

fn signed(keys: &Keys, kind: u16, created_at: u64, content: &str, tags: Vec<Tag>) -> Event {
    EventBuilder::new(Kind::from(kind), content)
        .tags(tags)
        .custom_created_at(Timestamp::from_secs(created_at))
        .finalize(keys)
        .unwrap()
}

fn tag(values: &[&str]) -> Tag {
    Tag::parse(values.iter().copied()).unwrap()
}

fn coordinate(keys: &Keys, kind: u16, identifier: &str) -> Coordinate {
    Coordinate::new(Kind::from(kind), keys.public_key()).identifier(identifier)
}

fn naddr(coordinate: &Coordinate) -> String {
    Nip19Coordinate::new(coordinate.clone(), std::iter::empty::<RelayUrl>())
        .to_bech32()
        .unwrap()
}

#[derive(Debug)]
struct RecordQueries(mpsc::UnboundedSender<Filter>);

impl QueryPolicy for RecordQueries {
    fn admit_query<'a>(
        &'a self,
        query: &'a mut Filter,
        _addr: &'a std::net::SocketAddr,
    ) -> futures::future::BoxFuture<'a, QueryPolicyResult> {
        let _ = self.0.send(query.clone());
        Box::pin(async { QueryPolicyResult::Accept })
    }
}

pub(super) async fn observed_relay() -> (LocalRelay, mpsc::UnboundedReceiver<Filter>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let relay = LocalRelay::builder()
        .query_policy(RecordQueries(tx))
        .build();
    relay.run().await.unwrap();
    (relay, rx)
}

async fn publish(relay: &MockRelay, events: &[&Event]) {
    publish_to(relay.url().await, events).await;
}

pub(super) async fn publish_to(url: RelayUrl, events: &[&Event]) {
    let client = Client::default();
    client.add_relay(url.clone()).await.unwrap();
    client.connect_relay(url).await.unwrap();
    for event in events {
        client.send_event(event).await.unwrap();
    }
    client.shutdown().await;
}

fn present_json(read: &PublicEventPreviewRead) -> Event {
    match &read.preview {
        PublicEventPreview::Present { event_json, .. } => Event::from_json(event_json).unwrap(),
        other => panic!("expected a present preview, got {other:?}"),
    }
}

/// A loopback test app with White Noise's deployment, except that its
/// discovery indexers are `indexers`: these tests must never dial the real
/// public indexers `MarmotApp::with_relays` carries.
fn app_with_indexers(
    root: &std::path::Path,
    relays: Vec<String>,
    indexers: Vec<String>,
) -> MarmotApp {
    let deployment = MarmotDeployment {
        discovery_indexer_relays: indexers,
        ..MarmotDeployment::white_noise()
    };
    MarmotApp::with_relays_and_config(
        root,
        relays,
        MarmotAppConfig::white_noise()
            .with_deployment(deployment)
            .with_allow_loopback_relay_endpoints(true)
            .with_open_ranking_provider(None, Vec::new()),
    )
}

/// A temporary home with account `alice`.
fn alice_home() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    dir
}

async fn url(relay: &MockRelay) -> String {
    relay.url().await.to_string()
}

/// A NIP-65 relay list whose only relay is `write`, marked write-only.
fn relay_list(keys: &Keys, created_at: u64, write: &str) -> Event {
    signed(
        keys,
        10002,
        created_at,
        "",
        vec![tag(&["r", write, "write"])],
    )
}

fn nevent_by(id: nostr::prelude::EventId, author: &Keys) -> String {
    Nip19Event::new(id)
        .author(author.public_key())
        .to_bech32()
        .unwrap()
}

fn resolve(
    runtime: &crate::MarmotAppRuntime,
    reference: &str,
) -> impl Future<Output = PublicEventPreviewRead> {
    crate::client::boxed(|| async move {
        runtime
            .resolve_public_event_preview("alice", reference)
            .await
            .unwrap()
    })
}

fn assert_retryable(
    runtime: &crate::MarmotAppRuntime,
    reference: &str,
) -> impl Future<Output = ()> {
    crate::client::boxed(|| async move {
        let resolved = resolve(runtime, reference).await;
        assert_eq!(resolved.preview, PublicEventPreview::Missing);
        assert_uncached(runtime, reference);
    })
}

fn deletion(keys: &Keys, at: u64, event: &Event) -> Event {
    signed(keys, 5, at, "", vec![tag(&["e", &event.id.to_hex()])])
}

/// Nothing is stored for `reference`.
fn assert_uncached(runtime: &crate::MarmotAppRuntime, reference: &str) {
    assert_eq!(
        runtime
            .cached_public_event_previews("alice", &[reference.to_owned()])
            .unwrap()[0]
            .preview,
        PublicEventPreview::Missing
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_event_preview_cache_round_trips_across_runtime_restart() {
    let relay = MockRelay::run().await.unwrap();
    let keys = Keys::generate();
    let base = Timestamp::now().as_secs() - 1_000;
    let note = signed(&keys, 1, base, "note", Vec::new());
    let d = || vec![tag(&["d", "entry"])];
    let older = signed(&keys, 30023, base + 1, "first", d());
    let newer = signed(&keys, 30023, base + 2, "second", d());
    let regretted = signed(&keys, 1, base + 3, "regretted", Vec::new());
    let deletion = signed(
        &keys,
        5,
        base + 4,
        "",
        vec![tag(&["e", &regretted.id.to_hex()])],
    );
    publish(&relay, &[&note, &older, &newer, &deletion]).await;
    // A hint relay that never processed the deletion still serves the note.
    let stale = MockRelay::run().await.unwrap();
    publish(&stale, &[&regretted]).await;

    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();
    let app = app_with_indexers(
        dir.path(),
        vec![relay.url().await.to_string(), stale.url().await.to_string()],
        Vec::new(),
    );
    let runtime = app.runtime();

    let note_ref = note.id.to_bech32().unwrap();
    let article_ref = naddr(&coordinate(&keys, 30023, "entry"));
    // The link names the wrong author; the real author's deletion still counts.
    let regretted_ref = Nip19Event::new(regretted.id)
        .author(Keys::generate().public_key())
        .relays([stale.url().await])
        .to_bech32()
        .unwrap();
    let missing_ref = "ab".repeat(32);
    assert_uncached(&runtime, &note_ref);
    let resolved = resolve(&runtime, &note_ref).await;
    assert_eq!(resolved.reference, note_ref);
    assert_eq!(present_json(&resolved), note);
    let resolved = resolve(&runtime, &article_ref).await;
    assert_eq!(present_json(&resolved), newer);
    let resolved = resolve(&runtime, &regretted_ref).await;
    assert_eq!(resolved.preview, PublicEventPreview::Deleted);
    let resolved = resolve(&runtime, "not a reference").await;
    assert_eq!(resolved.preview, PublicEventPreview::Unsupported);

    // Each account has its own cache.
    assert_eq!(
        runtime
            .cached_public_event_previews("bob", std::slice::from_ref(&note_ref))
            .unwrap()[0]
            .preview,
        PublicEventPreview::Missing
    );
    let batch = vec![
        note_ref.clone(),
        article_ref.clone(),
        regretted_ref.clone(),
        note.id.to_hex(),
        missing_ref.clone(),
        "garbage".to_owned(),
    ];
    let states = |reads: &[PublicEventPreviewRead]| {
        reads
            .iter()
            .map(|read| match read.preview {
                PublicEventPreview::Present { .. } => "present",
                PublicEventPreview::Deleted => "deleted",
                PublicEventPreview::Missing => "missing",
                PublicEventPreview::Unsupported => "unsupported",
            })
            .collect::<Vec<_>>()
    };
    let before = runtime
        .cached_public_event_previews("alice", &batch)
        .unwrap();
    let expected = [
        "present",
        "present",
        "deleted",
        "present",
        "missing",
        "unsupported",
    ];
    assert_eq!(states(&before), expected);
    assert_eq!(
        before
            .iter()
            .map(|read| read.reference.as_str())
            .collect::<Vec<_>>(),
        batch.iter().map(String::as_str).collect::<Vec<_>>()
    );
    runtime.shutdown_and_close().await.unwrap();
    relay.shutdown();
    stale.shutdown();

    // Offline restart: cached reads never wait on the network.
    let app = app_with_indexers(dir.path(), vec!["ws://127.0.0.1:1".to_owned()], Vec::new());
    let runtime = app.runtime();
    let after = runtime
        .cached_public_event_previews("alice", &batch)
        .unwrap();
    assert_eq!(after, before);
    assert_eq!(present_json(&after[1]), newer);
    // A cached event-ID preview resolves locally without a relay.
    let resolved = resolve(&runtime, &note_ref).await;
    assert_eq!(present_json(&resolved), note);
    // A failed fetch is not stored as a miss, and keeps nothing.
    let resolved = resolve(&runtime, &missing_ref).await;
    assert_eq!(resolved.preview, PublicEventPreview::Missing);
    runtime.shutdown_and_close().await.unwrap();
}

/// Deletions the first query cannot attribute are fetched from the verified
/// author: crowded event-ID answers, an article linked by ID, and an `naddr`
/// version deleted by ID on another relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deletion_follow_ups_reach_the_verified_author() {
    let relay = MockRelay::run().await.unwrap();
    let stale = MockRelay::run().await.unwrap();
    let keys = Keys::generate();
    let base = Timestamp::now().as_secs() - 1_000;
    let d = || vec![tag(&["d", "entry"])];

    // Sixteen newer third-party requests fill the unattributed answer.
    let note = signed(&keys, 1, base, "note", Vec::new());
    let e = || vec![tag(&["e", &note.id.to_hex()])];
    let real = signed(&keys, 5, base + 1, "", e());
    let spam = (0..EVENT_DELETION_QUERY_LIMIT)
        .map(|index| signed(&Keys::generate(), 5, base + 10 + index as u64, "", e()))
        .collect::<Vec<_>>();
    // An article linked by ID, deleted only by coordinate.
    let article = signed(&keys, 30023, base, "article", vec![tag(&["d", "other"])]);
    let a_deletion = signed(
        &keys,
        5,
        base + 1,
        "",
        vec![tag(&["a", &coordinate(&keys, 30023, "other").to_string()])],
    );
    // An `naddr` whose newest version was deleted by ID.
    let v1 = signed(&keys, 30023, base, "v1", d());
    let v2 = signed(&keys, 30023, base + 1, "v2", d());
    let v2_deletion = signed(&keys, 5, base + 2, "", vec![tag(&["e", &v2.id.to_hex()])]);

    let mut on_relay = vec![&real, &a_deletion, &v1, &v2_deletion];
    on_relay.extend(spam.iter());
    publish(&relay, &on_relay).await;
    publish(&stale, &[&note, &article, &v2]).await;

    let dir = alice_home();
    let app = app_with_indexers(
        dir.path(),
        vec![relay.url().await.to_string(), stale.url().await.to_string()],
        Vec::new(),
    );
    let runtime = app.runtime();
    let hint = stale.url().await;
    let nevent = |id| {
        Nip19Event::new(id)
            .relays([hint.clone()])
            .to_bech32()
            .unwrap()
    };
    let naddr_ref = Nip19Coordinate::new(coordinate(&keys, 30023, "entry"), [hint.clone()])
        .to_bech32()
        .unwrap();

    for reference in [nevent(note.id), nevent(article.id)] {
        let resolved = resolve(&runtime, &reference).await;
        assert_eq!(resolved.preview, PublicEventPreview::Deleted);
    }
    let resolved = resolve(&runtime, &naddr_ref).await;
    assert_eq!(present_json(&resolved), v1);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cached_reads_reject_oversized_batches() {
    let dir = alice_home();
    let app = MarmotApp::with_relay(dir.path(), "ws://127.0.0.1:1");
    let runtime = app.runtime();
    let references = vec!["ab".repeat(32); MAX_PUBLIC_EVENT_REFERENCES + 1];
    assert!(matches!(
        runtime.cached_public_event_previews("alice", &references),
        Err(AppError::InvalidPublicEventReferences(_))
    ));
    let references: Vec<_> = (0..MAX_PUBLIC_EVENT_REFERENCES)
        .map(|i| format!("garbage-{i}"))
        .collect();
    let reads = runtime
        .cached_public_event_previews("alice", &references)
        .unwrap();
    assert_eq!(reads.len(), MAX_PUBLIC_EVENT_REFERENCES);
    for (read, reference) in reads.iter().zip(references) {
        assert_eq!(read.reference, reference);
        assert_eq!(read.preview, PublicEventPreview::Unsupported);
    }
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn automatic_preview_refresh_drops_sender_supplied_relay_hints() {
    let (configured, mut requests) = observed_relay().await;
    let (hint, hinted_requests) = observed_relay().await;
    let note = signed(
        &Keys::generate(),
        1,
        Timestamp::now().as_secs(),
        "hint only",
        vec![],
    );
    publish_to(hint.url().await, &[&note]).await;
    let reference = Nip19Event::new(note.id)
        .relays([hint.url().await])
        .to_bech32()
        .unwrap();
    let dir = alice_home();
    let endpoint = configured.url().await.to_string();
    let app = app_with_indexers(dir.path(), vec![endpoint.clone()], vec![]);
    assert_eq!(
        app.directory().public_event_query_relays_for_test(),
        [TransportEndpoint(endpoint)]
    );
    let runtime = app.runtime();
    assert_eq!(
        resolve(&runtime, &reference).await.preview,
        PublicEventPreview::Missing
    );
    runtime.shutdown_and_close().await.unwrap();
    assert!(
        std::iter::from_fn(|| requests.try_recv().ok())
            .any(|q| q.ids.is_some_and(|ids| ids.contains(&note.id)))
    );
    assert!(
        hinted_requests.is_empty(),
        "the sender's relay received a query"
    );
}

/// `MarmotApp::directory()` builds a new service per call, so the cooldowns
/// must live in the app's shared state rather than in the service.
#[test]
fn refresh_cooldowns_outlive_the_service_that_started_them() {
    let dir = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relays(dir.path(), vec!["wss://relay.example".to_owned()]);
    let key = "alice\nnote".to_owned();
    assert!(
        !app.directory()
            .public_event_refresh_cooling_down_for_test(&key)
    );
    app.directory()
        .start_public_event_refresh_cooldown_for_test(key.clone());
    assert!(
        app.directory()
            .public_event_refresh_cooling_down_for_test(&key)
    );
    assert!(
        app.clone()
            .directory()
            .public_event_refresh_cooling_down_for_test(&key)
    );
}

/// Hint-less references the operational relays miss resolve from the
/// deployment's discovery indexers, after the operational relays: a hit there,
/// or on a hint relay, sends no supplementary query, so a deletion only the
/// indexer holds is never read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hintless_references_resolve_from_discovery_indexers() {
    let operational = MockRelay::run().await.unwrap();
    let hint = MockRelay::run().await.unwrap();
    let indexer = MockRelay::run().await.unwrap();
    let keys = Keys::generate();
    let base = Timestamp::now().as_secs() - 1_000;
    let by_note1 = signed(&keys, 1, base, "only on the indexer", Vec::new());
    let by_hex = signed(&keys, 1, base + 1, "also only on the indexer", Vec::new());
    let on_operational = signed(&keys, 1, base + 2, "operational", Vec::new());
    let on_hint = signed(&keys, 1, base + 3, "hinted", Vec::new());
    let deletes = |event: &Event| deletion(&keys, base + 10, event);
    let (late_operational, late_hint) = (deletes(&on_operational), deletes(&on_hint));
    publish(&operational, &[&on_operational]).await;
    publish(&hint, &[&on_hint]).await;
    publish(
        &indexer,
        &[
            &by_note1,
            &by_hex,
            &on_operational,
            &on_hint,
            &late_operational,
            &late_hint,
        ],
    )
    .await;

    let dir = alice_home();
    let app = app_with_indexers(
        dir.path(),
        vec![url(&operational).await],
        vec![url(&indexer).await],
    );
    let runtime = app.runtime();
    for (reference, expected) in [
        (by_note1.id.to_bech32().unwrap(), &by_note1),
        (by_hex.id.to_hex(), &by_hex),
        (on_operational.id.to_bech32().unwrap(), &on_operational),
    ] {
        let resolved = resolve(&runtime, &reference).await;
        assert_eq!(&present_json(&resolved), expected, "{reference}");
    }
    // Decision 3A (mdk#4225): sender-supplied relay hints are dropped from
    // automatic preview refreshes, so `hint` is not dialed and the configured
    // operational + indexer relays see no live copy of `on_hint`.
    let hinted_ref = Nip19Event::new(on_hint.id)
        .relays([hint.url().await])
        .to_bech32()
        .unwrap();
    let hinted = resolve(&runtime, &hinted_ref).await;
    assert_eq!(hinted.preview, PublicEventPreview::Missing);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn automatic_previews_skip_advertised_and_cached_write_relays() {
    let operational = MockRelay::run().await.unwrap();
    let (indexer, mut indexer_queries) = observed_relay().await;
    let (author_relay, author_queries) = observed_relay().await;
    let (cached_relay, cached_queries) = observed_relay().await;
    let (forger_relay, forger_queries) = observed_relay().await;
    let (author, cached_author, forger) = (Keys::generate(), Keys::generate(), Keys::generate());
    let base = Timestamp::now().as_secs() - 1_000;

    let note = signed(&author, 1, base, "note", Vec::new());
    let article = signed(&author, 30023, base, "article", vec![tag(&["d", "entry"])]);
    let cached_note = signed(&cached_author, 1, base, "cached route", Vec::new());
    // The forger names itself as author of someone else's note, serves the
    // real note with its own deletion of it, and its own unrelated note.
    let borrowed = signed(&author, 1, base + 1, "borrowed", Vec::new());
    let forged_deletion = signed(
        &forger,
        5,
        base + 2,
        "",
        vec![tag(&["e", &borrowed.id.to_hex()])],
    );
    let forger_note = signed(&forger, 1, base + 3, "forger", Vec::new());
    publish_to(
        indexer.url().await,
        &[
            &relay_list(&author, base, &author_relay.url().await.to_string()),
            &relay_list(&forger, base, &forger_relay.url().await.to_string()),
        ],
    )
    .await;
    publish_to(author_relay.url().await, &[&note, &article]).await;
    publish_to(cached_relay.url().await, &[&cached_note]).await;
    publish_to(
        forger_relay.url().await,
        &[&borrowed, &forged_deletion, &forger_note],
    )
    .await;

    let dir = alice_home();
    let app = app_with_indexers(
        dir.path(),
        vec![url(&operational).await],
        vec![indexer.url().await.to_string()],
    );
    let mut cached = AccountRelayListStatus::empty();
    cached.nip65.created_at = base;
    cached.nip65.write_relays = vec![cached_relay.url().await.to_string()];
    cached.nip65.relays = cached.nip65.write_relays.clone();
    cached.refresh();
    app.directory()
        .remember_directory_relay_lists(&cached_author.public_key().to_hex(), &cached)
        .unwrap();
    let runtime = app.runtime();

    // mdk#4225 (Decision 3A): automatic event-preview refreshes never dial
    // author-advertised NIP-65 write relays (whether from indexers or local
    // cache), so events hosted only on external author relays stay Missing.
    for reference in [
        nevent_by(note.id, &author),
        naddr(&coordinate(&author, 30023, "entry")),
        nevent_by(cached_note.id, &cached_author),
        nevent_by(borrowed.id, &forger),
    ] {
        assert_eq!(
            resolve(&runtime, &reference).await.preview,
            PublicEventPreview::Missing
        );
    }
    let absent = signed(&author, 1, base + 4, "never published", Vec::new());
    let reference = nevent_by(absent.id, &forger);
    assert_retryable(&runtime, &reference).await;
    runtime.shutdown_and_close().await.unwrap();
    let queries: Vec<_> = std::iter::from_fn(|| indexer_queries.try_recv().ok()).collect();
    for id in [note.id, cached_note.id, borrowed.id, absent.id] {
        assert!(
            queries
                .iter()
                .any(|q| q.ids.as_ref().is_some_and(|ids| ids.contains(&id))),
            "indexer missed {id}"
        );
    }
    assert!(
        queries.iter().any(|query| {
            let filter = serde_json::to_value(query).unwrap();
            filter["authors"] == serde_json::json!([author.public_key().to_hex()])
                && filter["kinds"] == serde_json::json!([30023])
                && filter["#d"] == serde_json::json!(["entry"])
        }),
        "indexer missed the article coordinate"
    );
    assert!(author_queries.is_empty(), "queried the advertised relay");
    assert!(cached_queries.is_empty(), "queried the cached write relay");
    assert!(
        forger_queries.is_empty(),
        "queried the claimed author's relay"
    );
}

/// An uncached author's relay list is read from the discovery indexers only,
/// never the directory or operational relays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uncached_author_relay_lists_come_only_from_indexers() {
    let operational = MockRelay::run().await.unwrap();
    let indexer = MockRelay::run().await.unwrap();
    let author_relay = MockRelay::run().await.unwrap();
    let author = Keys::generate();
    let base = Timestamp::now().as_secs() - 1_000;
    let note = signed(&author, 1, base, "note", Vec::new());
    publish(
        &operational,
        &[&relay_list(&author, base, &url(&author_relay).await)],
    )
    .await;
    publish(&author_relay, &[&note]).await;

    let dir = alice_home();
    let app = app_with_indexers(
        dir.path(),
        vec![url(&operational).await],
        vec![url(&indexer).await],
    );
    let runtime = app.runtime();
    let reference = nevent_by(note.id, &author);
    assert_retryable(&runtime, &reference).await;
    runtime.shutdown_and_close().await.unwrap();
}

/// An incomplete supplementary query must not persist a miss.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unfinished_supplementary_reads_leave_references_retryable() {
    use nostr_sdk::local_relay::LocalRelayBuilderNip42;
    let restricted = LocalRelay::builder()
        .nip42(LocalRelayBuilderNip42::read())
        .build();
    restricted.run().await.unwrap();
    let operational = MockRelay::run().await.unwrap();
    let indexer = MockRelay::run().await.unwrap();
    let author_relay = MockRelay::run().await.unwrap();
    let author = Keys::generate();
    let base = Timestamp::now().as_secs() - 1_000;
    let on_indexer = signed(&author, 1, base, "on the indexer", Vec::new());
    let on_author_relay = signed(&author, 1, base + 1, "on the write relay", Vec::new());
    publish(
        &indexer,
        &[
            &relay_list(&author, base, &url(&author_relay).await),
            &on_indexer,
        ],
    )
    .await;
    publish(&author_relay, &[&on_author_relay]).await;

    // Only an unreachable indexer: nothing resolves, nothing is stored.
    let dir = alice_home();
    let app = app_with_indexers(
        dir.path(),
        vec![url(&operational).await],
        vec!["ws://127.0.0.1:1".to_owned()],
    );
    let runtime = app.runtime();
    let reference = on_indexer.id.to_hex();
    assert_retryable(&runtime, &reference).await;
    runtime.shutdown_and_close().await.unwrap();

    let app = app_with_indexers(
        dir.path(),
        vec![url(&operational).await],
        vec![url(&indexer).await],
    );
    let runtime = app.runtime();
    assert_eq!(
        present_json(&resolve(&runtime, &reference).await),
        on_indexer
    );
    runtime.shutdown_and_close().await.unwrap();

    // One indexer requires authentication. The other still answers.
    let dir = alice_home();
    let app = app_with_indexers(
        dir.path(),
        vec![url(&operational).await],
        vec![restricted.url().await.to_string(), url(&indexer).await],
    );
    let runtime = app.runtime();
    let resolved = resolve(&runtime, &nevent_by(on_indexer.id, &author)).await;
    assert_eq!(present_json(&resolved), on_indexer);
    let reference = nevent_by(on_author_relay.id, &author);
    assert_retryable(&runtime, &reference).await;
    let recorded = app
        .directory()
        .directory_entry_for_test(&author.public_key().to_hex())
        .unwrap();
    assert!(
        recorded.is_none_or(|entry| entry.relay_lists.nip65.created_at == 0),
        "a partial read must not record the author's relay list"
    );
    publish(&indexer, &[&on_author_relay]).await;
    assert_eq!(
        resolve(&runtime, &reference).await.preview,
        PublicEventPreview::Missing
    );
    // Evict the oldest cooldown without sleeping for 30 seconds. The retry
    // uses the same account, runtime, reference and persistent cache.
    let directory = app.directory();
    let key = format!("alice\nevent:{}", on_author_relay.id.to_hex());
    assert!(directory.public_event_refresh_cooling_down_for_test(&key));
    for i in 0..256 {
        directory.start_public_event_refresh_cooldown_for_test(format!("alice\nevent:{i:064x}"));
    }
    assert!(!directory.public_event_refresh_cooling_down_for_test(&key));
    assert_eq!(
        present_json(&resolve(&runtime, &reference).await),
        on_author_relay
    );
    runtime.shutdown_and_close().await.unwrap();
}

/// A deletion on any queried configured relay suppresses the preview: the
/// operational relays or a configured discovery indexer. Author-selected write
/// relays are never dialed by automatic preview refreshes (mdk#4225).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deletions_count_across_every_queried_relay() {
    let operational = MockRelay::run().await.unwrap();
    let indexer_a = MockRelay::run().await.unwrap();
    let indexer_b = MockRelay::run().await.unwrap();
    let author = Keys::generate();
    let base = Timestamp::now().as_secs() - 1_000;
    let deletes = |event: &Event| deletion(&author, base + 10, event);
    let deleted_on_operational = signed(&author, 1, base, "one", Vec::new());
    let deleted_on_indexer = signed(&author, 1, base + 1, "two", Vec::new());
    publish(&operational, &[&deletes(&deleted_on_operational)]).await;
    publish(&indexer_a, &[&deleted_on_operational, &deleted_on_indexer]).await;
    publish(&indexer_b, &[&deletes(&deleted_on_indexer)]).await;

    let dir = alice_home();
    let app = app_with_indexers(
        dir.path(),
        vec![url(&operational).await],
        vec![url(&indexer_a).await, url(&indexer_b).await],
    );
    let runtime = app.runtime();
    for reference in [
        deleted_on_operational.id.to_hex(),
        nevent_by(deleted_on_indexer.id, &author),
    ] {
        let resolved = resolve(&runtime, &reference).await;
        assert_eq!(resolved.preview, PublicEventPreview::Deleted, "{reference}");
    }
    runtime.shutdown_and_close().await.unwrap();
}

#[test]
fn supplementary_relays_count_only_distinct_safe_unqueried_indexers_toward_the_cap() {
    let dir = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relays_and_config(
        dir.path(),
        vec!["wss://relay.example".to_owned()],
        MarmotAppConfig::white_noise().with_open_ranking_provider(None, Vec::new()),
    );
    let endpoints = |urls: &[&str]| {
        urls.iter()
            .map(|url| TransportEndpoint((*url).to_owned()))
            .collect::<Vec<_>>()
    };
    let canonical = |urls: &[&str]| {
        urls.iter()
            .map(|url| TransportEndpoint(RelayUrl::parse(url).unwrap().to_string()))
            .collect::<Vec<_>>()
    };
    let directory = app.directory();
    let queried = directory.public_event_query_relays_for_test();
    let plan = |indexers: &[&str]| {
        directory.public_event_supplementary_relays_for_test(
            &queried,
            &endpoints(indexers),
            Vec::new(),
        )
    };
    let indexers = [
        "wss://index1.example",
        "wss://index2.example",
        "wss://index3.example",
        "wss://index4.example",
        "wss://index5.example",
        "wss://index6.example",
        "wss://index7.example",
        "wss://index8.example",
        "wss://index9.example",
    ];
    let mut candidates = vec![
        "wss://INDEX1.example:443",
        "wss://relay.example/",
        "ws://127.0.0.1:7777",
        "wss://10.0.0.1",
        "wss://index2.example",
        "wss://index2.example/",
    ];
    candidates.extend(indexers);
    assert_eq!(plan(&candidates), canonical(&indexers[..8]));
    assert_eq!(plan(&indexers[..5]), canonical(&indexers[..5]));
    assert!(plan(&[]).is_empty());
}

/// White Noise passes five indexers, which may each hold a different signed
/// version of an author's relay list. Every reply fits the read, so the author
/// route survives and the newest version picks the write relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_list_reads_hold_one_version_from_every_indexer() {
    let operational = MockRelay::run().await.unwrap();
    let author_relay = MockRelay::run().await.unwrap();
    let mut indexers = Vec::new();
    for _ in 0..5 {
        indexers.push(MockRelay::run().await.unwrap());
    }
    let author = Keys::generate();
    let base = Timestamp::now().as_secs() - 1_000;
    let note = signed(&author, 1, base, "only on the write relay", Vec::new());
    publish(&author_relay, &[&note]).await;
    let newest = indexers.len() - 1;
    for (version, indexer) in indexers.iter().enumerate() {
        let write = if version == newest {
            url(&author_relay).await
        } else {
            format!("wss://old{version}.example")
        };
        publish(
            indexer,
            &[&relay_list(&author, base + version as u64, &write)],
        )
        .await;
    }

    let dir = alice_home();
    let mut indexer_urls = Vec::new();
    for indexer in &indexers {
        indexer_urls.push(url(indexer).await);
    }
    let app = app_with_indexers(dir.path(), vec![url(&operational).await], indexer_urls);
    let runtime = app.runtime();
    let resolved = resolve(&runtime, &nevent_by(note.id, &author)).await;
    assert_eq!(
        resolved.preview,
        PublicEventPreview::Missing,
        "automatic preview refreshes must never dial author-advertised write relays"
    );
    runtime.shutdown_and_close().await.unwrap();
}

/// A neutral deployment configures no indexers, so a miss dials none: the
/// supplementary query gets only author relays, and here there are none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn neutral_deployments_never_dial_indexers() {
    let operational = MockRelay::run().await.unwrap();
    let dir = alice_home();
    let app = MarmotApp::with_relays_and_config(
        dir.path(),
        vec![url(&operational).await],
        MarmotAppConfig::default().with_allow_loopback_relay_endpoints(true),
    );
    assert!(app.discovery_indexer_relays().is_empty());
    let queried = app.directory().public_event_query_relays_for_test();
    assert!(
        app.directory()
            .public_event_supplementary_relays_for_test(
                &queried,
                &app.discovery_indexer_relays(),
                Vec::new()
            )
            .is_empty()
    );
    let runtime = app.runtime();
    let reference = "ab".repeat(32);
    assert_retryable(&runtime, &reference).await;
    runtime.shutdown_and_close().await.unwrap();
}

/// A relay-list version dated past the allowed clock skew is not current: it
/// never outranks the current version, as everywhere else in the directory.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn future_dated_relay_lists_never_pick_the_write_relays() {
    let operational = MockRelay::run().await.unwrap();
    let current = MockRelay::run().await.unwrap();
    let future = MockRelay::run().await.unwrap();
    let author_relay = MockRelay::run().await.unwrap();
    let author = Keys::generate();
    let now = Timestamp::now().as_secs();
    let note = signed(
        &author,
        1,
        now - 1_000,
        "only on the write relay",
        Vec::new(),
    );
    publish(&author_relay, &[&note]).await;
    publish(
        &current,
        &[&relay_list(&author, now - 500, &url(&author_relay).await)],
    )
    .await;
    publish(
        &future,
        &[&relay_list(
            &author,
            now + 86_400,
            "wss://elsewhere.example",
        )],
    )
    .await;

    let dir = alice_home();
    let app = app_with_indexers(
        dir.path(),
        vec![url(&operational).await],
        vec![url(&current).await, url(&future).await],
    );
    let runtime = app.runtime();
    let resolved = resolve(&runtime, &nevent_by(note.id, &author)).await;
    assert_eq!(
        resolved.preview,
        PublicEventPreview::Missing,
        "automatic preview refreshes must never dial author-advertised write relays"
    );
    runtime.shutdown_and_close().await.unwrap();
}
