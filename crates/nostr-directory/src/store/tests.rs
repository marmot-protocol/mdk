use super::*;
use crate::published_records::key_package_fixtures::{
    engine_builder, key_package_record, signed_key_package,
};
use crate::{DirectoryAccount, DirectoryConfig, DirectoryState};
use std::sync::{Arc, Barrier, Mutex, mpsc};
use std::time::Duration;
use storage_sqlite::PublicDirectoryUserRecord;
use transport_nostr::MarmotRelayPlane;

type ChangeCallback = Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>>;

#[derive(Clone)]
struct Resources {
    account: DirectoryAccount,
    cache: DirectoryCache,
    shared: SqliteSharedStorage,
    changed: Option<ChangeCallback>,
    opening_shared: Option<ChangeCallback>,
}

impl Resources {
    fn new(
        account_id_hex: String,
        label: &str,
        cache: DirectoryCache,
        shared: SqliteSharedStorage,
    ) -> Self {
        Self {
            account: DirectoryAccount {
                account_id_hex,
                label: label.into(),
                local_signing: true,
                active_signing: true,
            },
            cache,
            shared,
            changed: None,
            opening_shared: None,
        }
    }
}

fn directory_config() -> DirectoryConfig {
    DirectoryConfig {
        directory_relays: vec![],
        default_relays: vec![],
        discovery_indexers: vec![],
        max_future_skew: Duration::from_secs(60),
        open_ranking: None,
        fallback_seeds: vec![],
        http_builder: Ok,
        test_clock: None,
    }
}

impl DirectoryResources for Resources {
    fn local_accounts(&self) -> Result<Vec<DirectoryAccount>, DirectoryError> {
        std::thread::yield_now();
        Ok(vec![self.account.clone()])
    }

    fn account_id_for_label(&self, _: &str) -> Result<String, DirectoryError> {
        Ok(self.account.account_id_hex.clone())
    }

    fn current_caches(&self) -> Result<Vec<DirectoryCache>, DirectoryError> {
        // Perturb scheduling at a real host boundary, without supplying a
        // snapshot, a result, or an ordering between the two writers.
        std::thread::yield_now();
        Ok(vec![self.cache.clone()])
    }

    fn cache_for_account(&self, _: &DirectoryAccount) -> Result<DirectoryCache, DirectoryError> {
        Ok(self.cache.clone())
    }

    fn shared_storage(&self) -> Result<SqliteSharedStorage, DirectoryError> {
        std::thread::yield_now();
        let callback = self
            .opening_shared
            .as_ref()
            .and_then(|slot| slot.lock().unwrap().take());
        if let Some(callback) = callback {
            callback();
        }
        Ok(self.shared.clone())
    }

    fn directory_entry_changed(&self, _: &str) {
        let callback = self
            .changed
            .as_ref()
            .and_then(|changed| changed.lock().unwrap().take());
        // The one-shot slot is unlocked before host code reenters Directory.
        if let Some(callback) = callback {
            callback();
        }
    }

    fn account_key_package_published(&self, _: &str) {}
}

struct NoopObservation;

impl crate::DirectoryObservation for NoopObservation {
    fn counts_only(self) -> Self {
        self
    }

    fn count(&self, _: &str, _: crate::ObservedUnit, _: u64) {}

    fn directory_sample(&self, _: &str, _: &str, _: u64) {}

    fn finish(self, _: &str) {}

    fn discard(self) {}
}

impl crate::DirectoryObserver for Resources {
    type Observation = NoopObservation;

    fn begin(
        &self,
        _: crate::ObservedFamily,
        _: &'static str,
        _: crate::ObservedUnit,
    ) -> Option<Self::Observation> {
        None
    }
}

fn relay_lists(created_at: u64) -> AccountRelayListStatus {
    let mut status = AccountRelayListStatus::empty();
    status.nip65.created_at = created_at;
    status.nip65.relays = vec!["wss://relay.example".into()];
    status.nip65.read_relays = status.nip65.relays.clone();
    status.nip65.write_relays = status.nip65.relays.clone();
    status.inbox.created_at = created_at;
    status.inbox.relays = status.nip65.relays.clone();
    status.refresh();
    status
}

fn check_snapshot(
    failures: &mut Vec<String>,
    tier: &str,
    round: u64,
    entry: Option<UserDirectoryRecord>,
    profile: &UserProfileMetadata,
    lists: &AccountRelayListStatus,
) {
    let Some(entry) = entry else {
        failures.push(format!("round {round}: {tier} has no directory entry"));
        return;
    };
    if entry.profile.as_ref() != Some(profile) || &entry.relay_lists != lists {
        failures.push(format!(
            "round {round}: {tier} lost an independently committed component \
             (profile stamp {:?}, NIP-65 stamp {}, inbox stamp {}, complete {})",
            entry.profile.as_ref().map(|value| value.created_at),
            entry.relay_lists.nip65.created_at,
            entry.relay_lists.inbox.created_at,
            entry.relay_lists.complete,
        ));
    }
}

/// Independent kind-0 and relay-list writes must survive in both stored
/// tiers. A whole-row read/modify/write without a shared mutation owner loses
/// one component when writers from separate Directory values overlap.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_profile_and_relay_writes_preserve_both_components() {
    const ROUNDS: u64 = 64;
    let temp = tempfile::tempdir().unwrap();
    let cache_path = temp.path().join("directory.sqlite3");
    let key = storage_sqlite::SqlCipherKey::raw([0x31; 32]);
    let cache = DirectoryCache::open(cache_path.clone(), &key).unwrap();
    let shared = SqliteSharedStorage::in_memory().unwrap();
    let account_id = nostr::prelude::Keys::generate().public_key().to_hex();
    let resources = Resources::new(account_id.clone(), "fixture", cache.clone(), shared.clone());
    let config = directory_config();
    let plane = MarmotRelayPlane::full_history();
    let state = DirectoryState::default();
    let mut failures = Vec::new();

    for round in 1..=ROUNDS {
        let profile = UserProfileMetadata {
            name: Some(format!("profile-{round}")),
            created_at: 1_000 + round,
            ..Default::default()
        };
        let lists = relay_lists(2_000 + round);
        let start = Arc::new(Barrier::new(2));

        // The host builds a fresh service value for each call while sharing
        // its DirectoryState and real storage handles, as MarmotApp does.
        let profile_directory = Directory::new(
            resources.clone(),
            config.clone(),
            plane.clone(),
            state.clone(),
        );
        let profile_account = account_id.clone();
        let profile_value = profile.clone();
        let profile_start = start.clone();
        let profile_writer = std::thread::spawn(move || {
            profile_start.wait();
            profile_directory.remember_directory_profile(&profile_account, &profile_value)
        });
        let relay_directory = Directory::new(
            resources.clone(),
            config.clone(),
            plane.clone(),
            state.clone(),
        );
        let relay_account = account_id.clone();
        let relay_value = lists.clone();
        let relay_writer = std::thread::spawn(move || {
            start.wait();
            relay_directory.remember_directory_relay_lists(&relay_account, &relay_value)
        });

        // Join both before checking anything, including a writer's error, so
        // an assertion cannot leave its peer blocked at the start barrier.
        let profile_result = profile_writer.join();
        let relay_result = relay_writer.join();
        profile_result.unwrap().unwrap();
        relay_result.unwrap().unwrap();
        check_snapshot(
            &mut failures,
            "encrypted cache",
            round,
            cache.entry(&account_id).unwrap(),
            &profile,
            &lists,
        );
        check_snapshot(
            &mut failures,
            "shared store",
            round,
            shared
                .public_directory_user(&account_id)
                .unwrap()
                .map(user_directory_record_from_public)
                .transpose()
                .unwrap(),
            &profile,
            &lists,
        );
    }

    cache.close().unwrap();
    let reopened = DirectoryCache::open(cache_path, &key).unwrap();
    check_snapshot(
        &mut failures,
        "reopened encrypted cache",
        ROUNDS,
        reopened.entry(&account_id).unwrap(),
        &UserProfileMetadata {
            name: Some(format!("profile-{ROUNDS}")),
            created_at: 1_000 + ROUNDS,
            ..Default::default()
        },
        &relay_lists(2_000 + ROUNDS),
    );
    reopened.close().unwrap();
    shared.close().unwrap();
    plane.shutdown().await;

    assert!(
        failures.is_empty(),
        "{} stored snapshots lost committed components; first failures:\n{}",
        failures.len(),
        failures.into_iter().take(8).collect::<Vec<_>>().join("\n"),
    );
}

/// Host notification must observe both tiers committed and may synchronously
/// call Directory again. Notifying before cache writes loses the nested
/// component; notifying while the mutation lane is held deadlocks that call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn change_callback_observes_full_write_and_preserves_a_reentrant_update() {
    let temp = tempfile::tempdir().unwrap();
    let key = storage_sqlite::SqlCipherKey::raw([0x32; 32]);
    let cache = DirectoryCache::open(temp.path().join("directory.sqlite3"), &key).unwrap();
    let shared = SqliteSharedStorage::in_memory().unwrap();
    let account_id = nostr::prelude::Keys::generate().public_key().to_hex();
    let changed = Arc::new(Mutex::new(None));
    let resources = Resources {
        account: DirectoryAccount {
            account_id_hex: account_id.clone(),
            label: "fixture".into(),
            local_signing: true,
            active_signing: true,
        },
        cache: cache.clone(),
        shared: shared.clone(),
        changed: Some(changed.clone()),
        opening_shared: None,
    };
    let config = directory_config();
    let plane = MarmotRelayPlane::full_history();
    let state = DirectoryState::default();
    let directory = Directory::new(
        resources.clone(),
        config.clone(),
        plane.clone(),
        state.clone(),
    );
    directory
        .remember_directory_profile(
            &account_id,
            &UserProfileMetadata {
                name: Some("before notification".into()),
                created_at: 90,
                ..Default::default()
            },
        )
        .unwrap();

    let profile = UserProfileMetadata {
        name: Some("notified profile".into()),
        created_at: 100,
        ..Default::default()
    };
    let observed_committed_profile = Arc::new(Mutex::new(None));
    let observation = observed_committed_profile.clone();
    let callback_cache = cache.clone();
    let callback_shared = shared.clone();
    let callback_account = account_id.clone();
    let callback_directory = Directory::new(resources, config, plane.clone(), state);
    let lists = relay_lists(200);
    let callback_lists = lists.clone();
    let callback_profile = profile.clone();
    *changed.lock().unwrap() = Some(Box::new(move || {
        let cached = callback_cache
            .entry(&callback_account)
            .unwrap()
            .map(|entry| public_directory_user_record(&entry))
            .transpose()
            .unwrap();
        let published = callback_shared
            .public_directory_user(&callback_account)
            .unwrap();
        let published_profile = published
            .as_ref()
            .and_then(|record| record.profile_json.as_ref())
            .map(|json| serde_json::from_str::<UserProfileMetadata>(json))
            .transpose()
            .unwrap();
        *observation.lock().unwrap() =
            Some(published_profile.as_ref() == Some(&callback_profile) && cached == published);
        callback_directory
            .remember_directory_relay_lists(&callback_account, &callback_lists)
            .unwrap();
    }));

    let profile_value = profile.clone();
    let profile_account = account_id.clone();
    let (done, completion) = mpsc::channel();
    let writer = std::thread::spawn(move || {
        let result = directory.remember_directory_profile(&profile_account, &profile_value);
        let _ = done.send(result);
    });
    // A positive completion guard reports a notification-under-lock deadlock
    // without joining a writer which can never finish.
    let result = completion
        .recv_timeout(Duration::from_secs(5))
        .expect("a host callback must complete its reentrant directory write");
    writer.join().unwrap();
    result.unwrap();

    let mut failures = Vec::new();
    if *observed_committed_profile.lock().unwrap() != Some(true) {
        failures
            .push("the host callback ran before both tiers contained the notified profile".into());
    }
    check_snapshot(
        &mut failures,
        "encrypted cache after reentrant update",
        1,
        cache.entry(&account_id).unwrap(),
        &profile,
        &lists,
    );
    check_snapshot(
        &mut failures,
        "shared store after reentrant update",
        1,
        shared
            .public_directory_user(&account_id)
            .unwrap()
            .map(user_directory_record_from_public)
            .transpose()
            .unwrap(),
        &profile,
        &lists,
    );
    cache.close().unwrap();
    shared.close().unwrap();
    plane.shutdown().await;
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_ingress_authenticates_before_writing_either_store() {
    use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Tag, Timestamp};
    use transport_nostr_peeler::NostrTransportEvent;

    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("directory.sqlite3");
    let key = storage_sqlite::SqlCipherKey::raw([0x25; 32]);
    let cache = DirectoryCache::open(path.clone(), &key).unwrap();
    let shared = SqliteSharedStorage::in_memory().unwrap();
    let keys = Keys::generate();
    let author = keys.public_key().to_hex();
    let resources = Resources::new(author.clone(), "fixture", cache.clone(), shared.clone());
    let plane = MarmotRelayPlane::full_history();
    let directory = Directory::new(
        resources,
        directory_config(),
        plane.clone(),
        DirectoryState::default(),
    );
    let record = |event| RelayEventRecord {
        endpoints: vec![cgka_traits::TransportEndpoint(
            "wss://source.example".into(),
        )],
        event,
    };
    for (kind, tag_name) in [(0, "p"), (3, "p"), (10002, "r"), (10050, "relay")] {
        let signed = |created_at, value: &str| {
            let event = EventBuilder::new(Kind::from(kind), format!(r#"{{"name":"{value}"}}"#))
                .tags([Tag::parse([tag_name, value]).unwrap()])
                .custom_created_at(Timestamp::from_secs(created_at))
                .finalize(&keys)
                .unwrap();
            NostrTransportEvent::from_nostr_event(&event).unwrap()
        };
        let first_follow = Keys::generate().public_key().to_hex();
        let second_follow = Keys::generate().public_key().to_hex();
        let initial = signed(
            100,
            if kind == 3 {
                &first_follow
            } else {
                "wss://initial.example"
            },
        );
        let newer = signed(
            200,
            if kind == 3 {
                &second_follow
            } else {
                "wss://newer.example"
            },
        );
        let before = shared.public_directory_user(&author).unwrap();
        let mut unsigned = newer.clone();
        unsigned.sig = None;
        directory
            .ingest_directory_relay_event(record(unsigned))
            .unwrap();
        assert_eq!(
            shared.public_directory_user(&author).unwrap(),
            before,
            "an unsigned event must not create or change a directory row"
        );
        directory
            .ingest_directory_relay_event(record(initial.clone()))
            .unwrap();
        let stored = cache.entry(&author).unwrap();
        let published = shared.public_directory_user(&author).unwrap();
        assert!(
            stored.is_some(),
            "the signed control must actually be stored"
        );
        let mut tampered = newer.clone();
        tampered.id = initial.id.clone();
        tampered.sig = initial.sig.clone();
        let parsed =
            nostr::event::Event::from_json(serde_json::to_vec(&tampered).unwrap()).unwrap();
        assert!(!parsed.verify_id());
        assert!(parsed.verify_signature());
        let mut invalid_signature = newer.clone();
        invalid_signature.sig = Some("00".repeat(64));
        for invalid in [tampered, invalid_signature] {
            directory
                .ingest_directory_relay_event(record(invalid))
                .unwrap();
            assert_eq!(
                cache.entry(&author).unwrap(),
                stored,
                "kind {kind}: cache changed"
            );
            assert_eq!(
                shared.public_directory_user(&author).unwrap(),
                published,
                "kind {kind}: shared row changed"
            );
        }
        directory
            .ingest_directory_relay_event(record(newer.clone()))
            .unwrap();
        assert_ne!(
            cache.entry(&author).unwrap(),
            stored,
            "a valid newer event must win"
        );
        let latest = cache.entry(&author).unwrap();
        for duplicate_or_stale in [newer, initial] {
            directory
                .ingest_directory_relay_event(record(duplicate_or_stale))
                .unwrap();
            assert_eq!(
                cache.entry(&author).unwrap(),
                latest,
                "kind {kind}: duplicate and stale authenticated events preserve freshness"
            );
        }
    }
    let expected = cache.entry(&author).unwrap();
    cache.close().unwrap();
    let reopened = DirectoryCache::open(path, &key).unwrap();
    assert_eq!(reopened.entry(&author).unwrap(), expected);
    reopened.close().unwrap();
    shared.close().unwrap();
    plane.shutdown().await;
}

/// Live kind-3 contact-list replays must not overwrite newer follow edges in
/// either the promoted directory row or the un-promoted search graph, even
/// across cache reopen, while an explicit same-second publish still wins over
/// a stale same-second relay echo.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_kind_3_recency_guards_search_graph_and_survives_reopen() {
    use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Tag, Timestamp};
    use transport_nostr_peeler::NostrTransportEvent;

    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("directory.sqlite3");
    let key = storage_sqlite::SqlCipherKey::raw([0x35; 32]);
    let cache = DirectoryCache::open(path.clone(), &key).unwrap();
    let shared = SqliteSharedStorage::in_memory().unwrap();
    let local_keys = Keys::generate();
    let local_author = local_keys.public_key().to_hex();
    let unknown_keys = Keys::generate();
    let unknown_author = unknown_keys.public_key().to_hex();
    let bob = Keys::generate().public_key().to_hex();
    let carol = Keys::generate().public_key().to_hex();
    let dave = Keys::generate().public_key().to_hex();

    let resources = Resources::new(
        local_author.clone(),
        "fixture",
        cache.clone(),
        shared.clone(),
    );
    let plane = MarmotRelayPlane::full_history();
    let directory = Directory::new(
        resources.clone(),
        directory_config(),
        plane.clone(),
        DirectoryState::default(),
    );
    let kind3 = |keys: &Keys, created_at: u64, follow: &str| {
        let event = EventBuilder::new(Kind::ContactList, "")
            .tags([Tag::parse(["p", follow]).unwrap()])
            .custom_created_at(Timestamp::from_secs(created_at))
            .finalize(keys)
            .unwrap();
        RelayEventRecord {
            endpoints: vec![cgka_traits::TransportEndpoint("wss://relay.example".into())],
            event: NostrTransportEvent::from_nostr_event(&event).unwrap(),
        }
    };

    // Un-promoted author: newer kind-3 populates search graph without promoting,
    // and an older kind-3 replay cannot overwrite it.
    directory
        .ingest_directory_relay_event(kind3(&unknown_keys, 200, &bob))
        .unwrap();
    assert!(cache.entry(&unknown_author).unwrap().is_none());
    assert_eq!(
        cache.search_graph_follows(&unknown_author).unwrap(),
        Some(vec![bob.clone()])
    );
    directory
        .ingest_directory_relay_event(kind3(&unknown_keys, 100, &carol))
        .unwrap();
    assert_eq!(
        cache.search_graph_follows(&unknown_author).unwrap(),
        Some(vec![bob.clone()])
    );

    // Promoted local account: explicit same-second publish wins, while an
    // equal-second or older live relay echo cannot overwrite it.
    directory.remember_directory_user(&local_author).unwrap();
    directory
        .ingest_directory_relay_event(kind3(&local_keys, 200, &bob))
        .unwrap();
    assert_eq!(
        cache.entry(&local_author).unwrap().unwrap().follows,
        vec![bob.clone()]
    );
    directory
        .remember_directory_follow_edges_for_search(
            &local_author,
            &FetchedFollowList {
                follows: vec![dave.clone()],
                source_relays: vec!["wss://relay.example".into()],
                created_at: 200,
            },
        )
        .unwrap();
    assert_eq!(
        cache.entry(&local_author).unwrap().unwrap().follows,
        vec![dave.clone()]
    );
    directory
        .ingest_directory_relay_event(kind3(&local_keys, 200, &bob))
        .unwrap();
    directory
        .ingest_directory_relay_event(kind3(&local_keys, 150, &carol))
        .unwrap();
    assert_eq!(
        cache.entry(&local_author).unwrap().unwrap().follows,
        vec![dave.clone()]
    );
    assert_eq!(
        cache.search_graph_follows(&local_author).unwrap(),
        Some(vec![dave.clone()])
    );

    // Promote the graph-only author: promotion seeds both `directory_users` and
    // `shared_storage` from the already-accepted search-graph contact list (200),
    // so neither stale replays (100) nor a conflicting first equal-timestamp live
    // event (200, carol) can overwrite the accepted follows ([bob]).
    directory
        .remember_directory_message_sender(&unknown_author)
        .unwrap();
    assert_eq!(
        cache.entry(&unknown_author).unwrap().unwrap().follows,
        vec![bob.clone()]
    );
    assert_eq!(
        cache
            .entry(&unknown_author)
            .unwrap()
            .unwrap()
            .follows_created_at,
        200
    );
    assert_eq!(
        shared
            .public_directory_user(&unknown_author)
            .unwrap()
            .unwrap()
            .follows,
        vec![bob.clone()]
    );
    // First equal-timestamp live event after promotion carries conflicting follows
    // ([carol] at 200) and must be rejected without touching either tier.
    directory
        .ingest_directory_relay_event(kind3(&unknown_keys, 200, &carol))
        .unwrap();
    directory
        .ingest_directory_relay_event(kind3(&unknown_keys, 100, &carol))
        .unwrap();
    directory
        .remember_directory_follow_list(
            &unknown_author,
            &FetchedFollowList {
                follows: vec![carol.clone()],
                source_relays: vec!["wss://relay.example".into()],
                created_at: 100,
            },
        )
        .unwrap();
    assert_eq!(
        cache.entry(&unknown_author).unwrap().unwrap().follows,
        vec![bob.clone()]
    );
    assert_eq!(
        shared
            .public_directory_user(&unknown_author)
            .unwrap()
            .unwrap()
            .follows,
        vec![bob.clone()]
    );
    assert_eq!(
        cache.search_graph_follows(&unknown_author).unwrap(),
        Some(vec![bob.clone()])
    );

    // Pre-existing lagging promoted row (e.g. upgraded DB where `directory_users`
    // has follows_created_at = 0 while search graph already holds [bob] at 200):
    // a conflicting equal-timestamp live event ([carol] at 200) must repair the
    // promoted row from the graph's stored [bob], never from [carol].
    let legacy_keys = Keys::generate();
    let legacy_author = legacy_keys.public_key().to_hex();
    directory.remember_directory_user(&legacy_author).unwrap();
    cache
        .remember_search_graph_follows(
            &legacy_author,
            &crate::ids::npub_for_account_id(&legacy_author).unwrap(),
            std::slice::from_ref(&bob),
            200,
            false,
        )
        .unwrap();
    directory
        .ingest_directory_relay_event(kind3(&legacy_keys, 200, &carol))
        .unwrap();
    assert_eq!(
        cache.entry(&legacy_author).unwrap().unwrap().follows,
        vec![bob.clone()]
    );
    assert_eq!(
        cache
            .entry(&legacy_author)
            .unwrap()
            .unwrap()
            .follows_created_at,
        200
    );
    assert_eq!(
        shared
            .public_directory_user(&legacy_author)
            .unwrap()
            .unwrap()
            .follows,
        vec![bob.clone()]
    );
    assert_eq!(
        cache.search_graph_follows(&legacy_author).unwrap(),
        Some(vec![bob.clone()])
    );

    // Partial write failure after `shared_storage` commits (cache write fails):
    // `shared_storage` advances to [dave] at 300 while the account cache still holds
    // [bob] at 200. Retrying the live event at 300 (even with conflicting payload
    // [carol]) must reconcile the lagging cache from `shared_storage`'s accepted [dave].
    let failing_cache = DirectoryCache::open(
        temp.path().join("failing-cache.sqlite3"),
        &storage_sqlite::SqlCipherKey::raw([0x39; 32]),
    )
    .unwrap();
    failing_cache
        .put(&cache.entry(&unknown_author).unwrap().unwrap())
        .unwrap();
    {
        let conn = failing_cache.lock().unwrap();
        conn.execute_batch(
            "CREATE TRIGGER fail_cache_write BEFORE UPDATE ON directory_users
             BEGIN SELECT RAISE(ABORT, 'simulated cache write failure'); END;",
        )
        .unwrap();
    }
    let partial_failure_directory = Directory::new(
        Resources {
            cache: failing_cache.clone(),
            ..resources.clone()
        },
        directory_config(),
        plane.clone(),
        DirectoryState::default(),
    );
    assert!(
        partial_failure_directory
            .ingest_directory_relay_event(kind3(&unknown_keys, 300, &dave))
            .is_err()
    );
    assert_eq!(
        shared
            .public_directory_user(&unknown_author)
            .unwrap()
            .unwrap()
            .follows,
        vec![dave.clone()]
    );
    assert_eq!(
        cache.search_graph_follows(&unknown_author).unwrap(),
        Some(vec![bob.clone()])
    );
    failing_cache.close().unwrap();
    directory
        .ingest_directory_relay_event(kind3(&unknown_keys, 300, &carol))
        .unwrap();
    assert_eq!(
        cache.entry(&unknown_author).unwrap().unwrap().follows,
        vec![dave.clone()]
    );
    assert_eq!(
        cache
            .entry(&unknown_author)
            .unwrap()
            .unwrap()
            .follows_created_at,
        300
    );
    assert_eq!(
        cache.search_graph_follows(&unknown_author).unwrap(),
        Some(vec![dave.clone()])
    );

    // Reopen cache: durable follows_created_at still blocks older replays for both
    // known and promoted graph-only authors.
    cache.close().unwrap();
    let reopened = DirectoryCache::open(path, &key).unwrap();
    let reopened_directory = Directory::new(
        Resources {
            cache: reopened.clone(),
            ..resources
        },
        directory_config(),
        plane.clone(),
        DirectoryState::default(),
    );
    reopened_directory
        .ingest_directory_relay_event(kind3(&local_keys, 180, &carol))
        .unwrap();
    reopened_directory
        .ingest_directory_relay_event(kind3(&unknown_keys, 250, &carol))
        .unwrap();
    reopened_directory
        .remember_directory_follow_list(
            &unknown_author,
            &FetchedFollowList {
                follows: vec![carol.clone()],
                source_relays: vec!["wss://relay.example".into()],
                created_at: 250,
            },
        )
        .unwrap();
    assert_eq!(
        reopened.entry(&local_author).unwrap().unwrap().follows,
        vec![dave.clone()]
    );
    assert_eq!(
        reopened
            .entry(&local_author)
            .unwrap()
            .unwrap()
            .follows_created_at,
        200
    );
    assert_eq!(
        reopened.entry(&unknown_author).unwrap().unwrap().follows,
        vec![dave.clone()]
    );
    assert_eq!(
        reopened.search_graph_follows(&unknown_author).unwrap(),
        Some(vec![dave])
    );

    reopened.close().unwrap();
    shared.close().unwrap();
    plane.shutdown().await;
}

/// Cached KeyPackages must respect recency and shared replacement/deletion
/// barriers: older KeyPackages cannot overwrite newer ones, live kind-5
/// deletions and newer malformed replacements clear cached `entry.key_package`
/// across both tiers, and replayed deleted KeyPackages stay rejected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_package_recency_barriers_and_live_kind_5_deletion_invalidation() {
    use cgka_traits::engine::KeyPackage;
    use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Tag, Timestamp};
    use transport_nostr_peeler::NostrTransportEvent;

    let temp = tempfile::tempdir().unwrap();
    let cache_a = DirectoryCache::open(
        temp.path().join("cache-a.sqlite3"),
        &storage_sqlite::SqlCipherKey::raw([0x36; 32]),
    )
    .unwrap();
    let cache_b_path = temp.path().join("cache-b.sqlite3");
    let cache_b_key = storage_sqlite::SqlCipherKey::raw([0x37; 32]);
    let cache_b = DirectoryCache::open(cache_b_path.clone(), &cache_b_key).unwrap();
    let shared = SqliteSharedStorage::in_memory().unwrap();
    let keys = Keys::generate();
    let author = keys.public_key().to_hex();
    let unknown_keys = Keys::generate();
    let unknown_author = unknown_keys.public_key().to_hex();

    let resources = Resources::new(author.clone(), "fixture", cache_a.clone(), shared.clone());
    let plane = MarmotRelayPlane::full_history();
    let config = directory_config();
    let directory = Directory::new(
        resources.clone(),
        config.clone(),
        plane.clone(),
        DirectoryState::default(),
    );

    let make_fetched = |slot: &str, event_id: &str, created_at: u64, byte: u8| FetchedKeyPackage {
        account_id_hex: author.clone(),
        key_package: KeyPackage::new(vec![byte; 32]),
        key_package_id: slot.to_owned(),
        key_package_ref_hex: format!("{byte:02x}").repeat(32),
        key_package_event_id: event_id.to_owned(),
        created_at,
        source_relays: vec!["wss://relay.example".into()],
        relay_lists: AccountRelayListStatus::empty(),
    };

    let now = crate::unix_now_seconds();
    let kp_newer = make_fetched("slot-1", &"bb".repeat(32), now - 300, 0x22);
    let kp_older_same_slot = make_fetched("slot-1", &"aa".repeat(32), now - 400, 0x11);
    let kp_tie_higher_id = make_fetched("slot-1", &"cc".repeat(32), now - 300, 0x12);
    let kp_other_slot = make_fetched("slot-2", &"dd".repeat(32), now - 400, 0x13);
    directory.remember_directory_key_package(&kp_newer).unwrap();
    // Seed a stale second cache before the deletion arrives.
    cache_b
        .put(&cache_a.entry(&author).unwrap().unwrap())
        .unwrap();
    cache_b.close().unwrap();

    // Older same-slot replay and same-second higher-id tie must not overwrite the cached slot.
    directory
        .remember_directory_key_package(&kp_older_same_slot)
        .unwrap();
    directory
        .remember_directory_key_package(&kp_tie_higher_id)
        .unwrap();
    assert_eq!(
        cache_a
            .entry(&author)
            .unwrap()
            .unwrap()
            .key_package
            .as_ref()
            .unwrap()
            .key_package_event_id,
        kp_newer.key_package_event_id
    );

    // Live relay ingest of a real signed older-slot kind-30443 event through
    // `ingest_directory_relay_event` must NOT regress a newer cached slot.
    {
        use cgka_traits::engine::CgkaEngine as _;

        let live_keys = Keys::generate();
        let live_author = live_keys.public_key().to_hex();
        let mut engine = engine_builder(&live_keys).build().unwrap();
        let newer_kp = engine.fresh_key_package().unwrap();
        let older_kp = engine.fresh_key_package().unwrap();
        let newer = signed_key_package(&live_keys, newer_kp, "live-slot-2", now - 250, false);
        let older = signed_key_package(&live_keys, older_kp, "live-slot-1", now - 350, false);
        let newer_id = newer.id.to_hex();
        let newer_record = key_package_record(&newer);
        let older_record = key_package_record(&older);
        check_late_package_evidence(&newer_record, directory.directory_freshness());
        directory
            .ingest_directory_relay_event(newer_record)
            .unwrap();
        directory
            .ingest_directory_relay_event(older_record)
            .unwrap();
        assert_eq!(
            cache_a
                .entry(&live_author)
                .unwrap()
                .unwrap()
                .key_package
                .as_ref()
                .unwrap()
                .key_package_event_id,
            newer_id
        );
    }

    // Explicitly remembering a different valid slot (e.g. selector choosing a non-last-resort
    // slot created earlier than a last-resort slot) must not be blocked by cross-slot created_at.
    directory
        .remember_directory_key_package(&kp_other_slot)
        .unwrap();
    assert_eq!(
        cache_a
            .entry(&author)
            .unwrap()
            .unwrap()
            .key_package
            .as_ref()
            .unwrap()
            .key_package_event_id,
        kp_other_slot.key_package_event_id
    );
    // Restore `slot-1` as the cached KeyPackage before exercising live kind-5 deletion.
    directory.remember_directory_key_package(&kp_newer).unwrap();
    assert_eq!(
        cache_a
            .entry(&author)
            .unwrap()
            .unwrap()
            .key_package
            .as_ref()
            .unwrap()
            .key_package_event_id,
        kp_newer.key_package_event_id
    );

    // Live kind-5 targeting the cached slot clears `entry.key_package` in both tiers.
    let delete_slot = EventBuilder::new(Kind::EventDeletion, "")
        .tags([
            Tag::parse(["k", &KIND_MARMOT_KEY_PACKAGE.to_string()]).unwrap(),
            Tag::parse(["a", &format!("{KIND_MARMOT_KEY_PACKAGE}:{author}:slot-1")]).unwrap(),
        ])
        .custom_created_at(Timestamp::from_secs(now - 200))
        .finalize(&keys)
        .unwrap();
    directory
        .ingest_directory_relay_event(RelayEventRecord {
            endpoints: vec![cgka_traits::TransportEndpoint("wss://relay.example".into())],
            event: NostrTransportEvent::from_nostr_event(&delete_slot).unwrap(),
        })
        .unwrap();
    assert!(
        cache_a
            .entry(&author)
            .unwrap()
            .unwrap()
            .key_package
            .is_none()
    );
    assert!(
        shared
            .public_directory_user(&author)
            .unwrap()
            .unwrap()
            .key_package_json
            .is_none()
    );

    // Reopening a previously closed cache that still had the deleted KeyPackage
    // on disk must not surface it past the shared deletion barrier.
    let reopened_b = DirectoryCache::open(cache_b_path, &cache_b_key).unwrap();
    let merged = directory
        .directory_entry_for_account_id_with_handles(
            &author,
            std::slice::from_ref(&reopened_b),
            &shared,
            &HashMap::new(),
        )
        .unwrap()
        .unwrap();
    assert!(merged.key_package.is_none());
    reopened_b.close().unwrap();

    // A replayed copy of the deleted KeyPackage must stay rejected.
    directory.remember_directory_key_package(&kp_newer).unwrap();
    assert!(
        cache_a
            .entry(&author)
            .unwrap()
            .unwrap()
            .key_package
            .is_none()
    );

    // Live kind-5 for an unknown author records the barrier without promoting them.
    let delete_unknown = EventBuilder::new(Kind::EventDeletion, "")
        .tags([
            Tag::parse(["k", &KIND_MARMOT_KEY_PACKAGE.to_string()]).unwrap(),
            Tag::parse([
                "a",
                &format!("{KIND_MARMOT_KEY_PACKAGE}:{unknown_author}:slot-x"),
            ])
            .unwrap(),
        ])
        .custom_created_at(Timestamp::from_secs(now - 200))
        .finalize(&unknown_keys)
        .unwrap();
    directory
        .ingest_directory_relay_event(RelayEventRecord {
            endpoints: vec![cgka_traits::TransportEndpoint("wss://relay.example".into())],
            event: NostrTransportEvent::from_nostr_event(&delete_unknown).unwrap(),
        })
        .unwrap();
    assert!(cache_a.entry(&unknown_author).unwrap().is_none());
    assert!(
        shared
            .public_directory_user(&unknown_author)
            .unwrap()
            .is_none()
    );

    // A newer valid KeyPackage after deletion is accepted; then a newer malformed
    // live kind-30443 for that same slot supersedes and clears it.
    let kp_fresh = make_fetched("slot-1", &"cc".repeat(32), now - 100, 0x33);
    directory.remember_directory_key_package(&kp_fresh).unwrap();
    assert_eq!(
        cache_a
            .entry(&author)
            .unwrap()
            .unwrap()
            .key_package
            .as_ref()
            .unwrap()
            .key_package_event_id,
        kp_fresh.key_package_event_id
    );
    let malformed_replacement = EventBuilder::new(
        Kind::from(KIND_MARMOT_KEY_PACKAGE as u16),
        "not-valid-base64!!!",
    )
    .tags([Tag::parse(["d", "slot-1"]).unwrap()])
    .custom_created_at(Timestamp::from_secs(now - 50))
    .finalize(&keys)
    .unwrap();
    assert!(
        directory
            .ingest_directory_relay_event(RelayEventRecord {
                endpoints: vec![cgka_traits::TransportEndpoint("wss://relay.example".into())],
                event: NostrTransportEvent::from_nostr_event(&malformed_replacement).unwrap(),
            })
            .is_err()
    );
    assert!(
        cache_a
            .entry(&author)
            .unwrap()
            .unwrap()
            .key_package
            .is_none()
    );

    cache_a.close().unwrap();
    shared.close().unwrap();
    plane.shutdown().await;
}

fn check_late_package_evidence(record: &RelayEventRecord, freshness: DirectoryFreshness) {
    use crate::published_records::{
        KeyPackageChecks, KeyPackageJournalFence, KeyPackageValidation, has_recovery_package,
        select_fenced_or_reject,
    };
    use storage_sqlite::{PublicKeyPackageBarrierKind, PublicKeyPackageBarrierRecord};

    fn select(
        record: &RelayEventRecord,
        freshness: DirectoryFreshness,
        checks: KeyPackageChecks<'_, '_>,
        fence: Option<&KeyPackageJournalFence>,
    ) -> Result<crate::KeyPackageSelection, DirectoryError> {
        let records = std::slice::from_ref(record);
        select_fenced_or_reject(
            &record.event.pubkey,
            records,
            freshness,
            checks,
            fence.map(|fence| fence.over(records)),
        )
        .map_err(|(error, _)| error)
    }
    let account = record.event.pubkey.as_str();
    let mut memo = KeyPackageValidation::new(None);
    assert!(has_recovery_package(
        account,
        std::slice::from_ref(record),
        freshness,
        &mut memo,
        None
    ));

    let mut changed = record.clone();
    changed.event.content.clear();
    assert!(matches!(
        select(
            &changed,
            freshness,
            KeyPackageChecks::Final(&mut memo),
            None
        ),
        Err(DirectoryError::InvalidKeyPackageEvent(_))
    ));

    let journal = SqliteSharedStorage::in_memory().unwrap();
    journal
        .put_public_key_package_barrier(&PublicKeyPackageBarrierRecord {
            account_id_hex: account.to_owned(),
            key_package_id: String::new(),
            kind: PublicKeyPackageBarrierKind::Deletion,
            event_id_hex: "cc".repeat(32),
            deleted_event_id: Some(record.event.id.clone()),
            event_created_at: freshness.now,
            observed_at: freshness.now,
        })
        .unwrap();
    let fence =
        KeyPackageJournalFence::new(journal.key_package_evidence_snapshot(account).unwrap());
    assert!(
        select(
            record,
            freshness,
            KeyPackageChecks::Final(&mut memo),
            Some(&fence)
        )
        .unwrap()
        .value
        .is_empty()
    );

    let mut rerouted = record.clone();
    rerouted.endpoints = vec![cgka_traits::TransportEndpoint(
        "wss://changed.example".into(),
    )];
    let final_selection = select(
        &rerouted,
        freshness,
        KeyPackageChecks::Final(&mut memo),
        None,
    )
    .unwrap();
    assert_eq!(
        final_selection.value[0].source_relays,
        ["wss://changed.example"]
    );
}

#[tokio::test]
async fn reply_keeps_late_deletion() {
    use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Tag, Timestamp};
    use std::sync::atomic::{AtomicU64, Ordering};
    use transport_nostr_peeler::NostrTransportEvent;

    let temp = tempfile::tempdir().unwrap();
    let key = storage_sqlite::SqlCipherKey::raw([0x31; 32]);
    let shared = SqliteSharedStorage::in_memory().unwrap();
    let first = Keys::generate();
    let second = Keys::generate();
    let now = crate::unix_now_seconds();
    let clock = Arc::new(AtomicU64::new(now));
    let advance = clock.clone();
    let opening_shared = Box::new(move || advance.store(now + 1, Ordering::SeqCst));
    let resources = Resources {
        account: DirectoryAccount {
            account_id_hex: first.public_key().to_hex(),
            label: "fixture".into(),
            local_signing: true,
            active_signing: true,
        },
        cache: DirectoryCache::open(temp.path().join("directory.sqlite3"), &key).unwrap(),
        shared: shared.clone(),
        changed: None,
        opening_shared: Some(Arc::new(Mutex::new(Some(opening_shared)))),
    };
    let plane = MarmotRelayPlane::full_history();
    let directory = Directory::new(
        resources,
        DirectoryConfig {
            test_clock: Some(clock),
            ..directory_config()
        },
        plane.clone(),
        DirectoryState::default(),
    );
    let target_event = "cc".repeat(32);
    let deletion = |keys: &Keys, created_at| RelayEventRecord {
        endpoints: vec![],
        event: NostrTransportEvent::from_nostr_event(
            &EventBuilder::new(Kind::EventDeletion, "")
                .tags([Tag::parse(["e", &target_event]).unwrap()])
                .custom_created_at(Timestamp::from_secs(created_at))
                .finalize(keys)
                .unwrap(),
        )
        .unwrap(),
    };
    let early = [deletion(&first, now)];
    let later = [deletion(&second, now + 61)];
    directory
        .journal_key_package_reply(
            [
                (early[0].event.pubkey.as_str(), early.as_slice()),
                (later[0].event.pubkey.as_str(), later.as_slice()),
            ]
            .into_iter(),
        )
        .await
        .unwrap();

    let snapshot = shared
        .key_package_evidence_snapshot(&later[0].event.pubkey)
        .unwrap();
    let [barrier] = snapshot.barriers.as_slice() else {
        panic!("expected one exact deletion: {snapshot:?}");
    };
    assert_eq!(
        barrier.deleted_event_id.as_deref(),
        Some(target_event.as_str())
    );
    assert_eq!(barrier.event_id_hex, later[0].event.id);
    plane.shutdown().await;
}

#[tokio::test]
async fn projection_ignores_eviction() {
    use cgka_traits::engine::KeyPackage;
    use storage_sqlite::{PublicKeyPackageBarrierKind, PublicKeyPackageBarrierRecord};

    let temp = tempfile::tempdir().unwrap();
    let cache = DirectoryCache::open(
        temp.path().join("directory.sqlite3"),
        &storage_sqlite::SqlCipherKey::raw([0x38; 32]),
    )
    .unwrap();
    let shared = SqliteSharedStorage::in_memory().unwrap();
    let account = "aa".repeat(32);
    let plane = MarmotRelayPlane::full_history();
    let directory = Directory::new(
        Resources::new(account.clone(), "fixture", cache.clone(), shared.clone()),
        directory_config(),
        plane.clone(),
        DirectoryState::default(),
    );

    let now = crate::unix_now_seconds();
    let deletion = |index| PublicKeyPackageBarrierRecord {
        account_id_hex: account.clone(),
        key_package_id: String::new(),
        event_id_hex: format!("{:064x}", index + 1000),
        deleted_event_id: Some(format!("{index:064x}")),
        event_created_at: now,
        observed_at: now,
        kind: PublicKeyPackageBarrierKind::Deletion,
    };
    // Cross the per-account barrier cap so a targetless ExactDeletion marker remains.
    let barriers: Vec<_> = (0..=500).map(deletion).collect();
    shared
        .put_key_package_evidence(&[(&[][..], &barriers)])
        .unwrap();

    let event_id = "bb".repeat(32);
    let lists = relay_lists(now - 1);
    let mut selected = vec![FetchedKeyPackage {
        account_id_hex: account.clone(),
        key_package: KeyPackage::new(vec![0xbb; 32]),
        key_package_id: "fresh-device".into(),
        key_package_ref_hex: "cc".repeat(32),
        key_package_event_id: event_id.clone(),
        created_at: now - 1,
        source_relays: lists.nip65.relays.clone(),
        relay_lists: lists.clone(),
    }];
    directory
        .project_member_key_packages(&account, &lists, &mut selected)
        .unwrap();
    assert_eq!(
        selected
            .first()
            .map(|package| &package.key_package_event_id),
        Some(&event_id)
    );
    assert!(
        cache
            .entry(&account)
            .unwrap()
            .unwrap()
            .key_package
            .is_none()
    );

    // A deletion that still names the event must fence the network result too.
    shared
        .put_public_key_package_barrier(&PublicKeyPackageBarrierRecord {
            deleted_event_id: Some(event_id),
            observed_at: now + 1,
            ..deletion(501)
        })
        .unwrap();
    directory
        .project_member_key_packages(&account, &lists, &mut selected)
        .unwrap();
    assert!(selected.is_empty());
    plane.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn updating_existing_directory_user_does_not_queue_sync_rebuild() {
    use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Tag, Timestamp};
    use tokio::sync::mpsc;
    use transport_nostr_peeler::NostrTransportEvent;

    let temp = tempfile::tempdir().unwrap();
    let cache = DirectoryCache::open(
        temp.path().join("directory.sqlite3"),
        &storage_sqlite::SqlCipherKey::raw([0x39; 32]),
    )
    .unwrap();
    let shared = SqliteSharedStorage::in_memory().unwrap();
    let keys = Keys::generate();
    let author = keys.public_key().to_hex();
    let plane = MarmotRelayPlane::full_history();
    let state = DirectoryState::default();
    let (commands, mut command_rx) = mpsc::channel(32);
    let dummy_task = tokio::spawn(std::future::pending::<()>());
    let handle = crate::sync::DirectorySyncHandle::from_parts_for_unit_test(
        commands,
        dummy_task.abort_handle(),
    );
    *state.sync_handle.write().unwrap() = Some(handle.clone());

    let directory = Directory::new(
        Resources::new(author.clone(), "fixture", cache.clone(), shared.clone()),
        directory_config(),
        plane.clone(),
        state,
    );

    let now = crate::unix_now_seconds();
    // Creating a new watched directory user must enqueue a sync rebuild.
    directory
        .remember_directory_profile_if_newer(
            &author,
            &UserProfileMetadata {
                name: Some("first".into()),
                created_at: now - 20,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(
        handle.rebuild_queued(),
        "adding a new directory user must enqueue a sync rebuild"
    );
    assert!(matches!(
        command_rx.try_recv(),
        Ok(crate::sync::DirectorySyncCommand::Rebuild { respond: None })
    ));
    handle.clear_rebuild_queued_for_unit_test();

    // Updating an already-watched user (profile, relay list, KeyPackage) must not
    // enqueue a sync rebuild because the watched author set did not change.
    directory
        .remember_directory_profile_if_newer(
            &author,
            &UserProfileMetadata {
                name: Some("second".into()),
                created_at: now - 10,
                ..Default::default()
            },
        )
        .unwrap();
    let relay_list_event = EventBuilder::new(Kind::from(10002), "")
        .tags([Tag::parse(["r", "wss://relay.example"]).unwrap()])
        .custom_created_at(Timestamp::from_secs(now - 9))
        .finalize(&keys)
        .unwrap();
    directory
        .ingest_directory_relay_event(RelayEventRecord {
            endpoints: vec![cgka_traits::TransportEndpoint("wss://relay.example".into())],
            event: NostrTransportEvent::from_nostr_event(&relay_list_event).unwrap(),
        })
        .unwrap();
    let kp = FetchedKeyPackage {
        account_id_hex: author.clone(),
        key_package: cgka_traits::engine::KeyPackage::new(vec![0xab; 32]),
        key_package_id: "slot-1".into(),
        key_package_ref_hex: "cc".repeat(32),
        key_package_event_id: "dd".repeat(32),
        created_at: now - 8,
        source_relays: vec!["wss://relay.example".into()],
        relay_lists: AccountRelayListStatus::empty(),
    };
    directory.remember_directory_key_package(&kp).unwrap();

    assert!(
        !handle.rebuild_queued(),
        "updating an existing directory user must not enqueue a sync rebuild"
    );
    assert!(
        matches!(command_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
        "no rebuild command should be sent when only an existing user changes"
    );

    dummy_task.abort();
    cache.close().unwrap();
    shared.close().unwrap();
    plane.shutdown().await;
}

#[tokio::test]
async fn remember_directory_key_package_round_trips_96_hex_sha384_ref() {
    use cgka_traits::engine::KeyPackage;

    let temp = tempfile::tempdir().unwrap();
    let cache = DirectoryCache::open(
        temp.path().join("directory.sqlite3"),
        &storage_sqlite::SqlCipherKey::raw([0x39; 32]),
    )
    .unwrap();
    let shared = SqliteSharedStorage::in_memory().unwrap();
    let account = "aa".repeat(32);
    let plane = MarmotRelayPlane::full_history();
    let directory = Directory::new(
        Resources::new(account.clone(), "fixture", cache.clone(), shared),
        directory_config(),
        plane.clone(),
        DirectoryState::default(),
    );

    let now = crate::unix_now_seconds();
    let sha384_ref_hex = "de".repeat(48);
    let fetched = FetchedKeyPackage {
        account_id_hex: account.clone(),
        key_package: KeyPackage::new(vec![0xde; 32]),
        key_package_id: "slot-sha384".into(),
        key_package_ref_hex: sha384_ref_hex.clone(),
        key_package_event_id: "ef".repeat(32),
        created_at: now - 10,
        source_relays: vec!["wss://relay.example".into()],
        relay_lists: AccountRelayListStatus::empty(),
    };
    directory.remember_directory_key_package(&fetched).unwrap();
    let cached = cache.entry(&account).unwrap().unwrap().key_package.unwrap();
    assert_eq!(cached.key_package_ref_hex, sha384_ref_hex);
    assert_eq!(cached.key_package_id, "slot-sha384");
    plane.shutdown().await;
}

#[tokio::test]
async fn live_key_package_ingest_writes_replacement_evidence_once_and_batches_transactions() {
    use cgka_traits::engine::CgkaEngine as _;
    use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Tag, Timestamp};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use transport_nostr_peeler::NostrTransportEvent;

    #[derive(Clone)]
    struct CountingResources {
        inner: Resources,
        local_accounts_calls: Arc<AtomicUsize>,
        current_caches_calls: Arc<AtomicUsize>,
        shared_storage_calls: Arc<AtomicUsize>,
        fail_shared_storage_calls: Arc<AtomicUsize>,
        advance_clock_on_fail: Option<(Arc<AtomicU64>, u64)>,
    }

    impl DirectoryResources for CountingResources {
        fn local_accounts(&self) -> Result<Vec<DirectoryAccount>, DirectoryError> {
            self.local_accounts_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.local_accounts()
        }

        fn account_id_for_label(&self, label: &str) -> Result<String, DirectoryError> {
            self.inner.account_id_for_label(label)
        }

        fn current_caches(&self) -> Result<Vec<DirectoryCache>, DirectoryError> {
            self.current_caches_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.current_caches()
        }

        fn cache_for_account(
            &self,
            account: &DirectoryAccount,
        ) -> Result<DirectoryCache, DirectoryError> {
            self.inner.cache_for_account(account)
        }

        fn shared_storage(&self) -> Result<SqliteSharedStorage, DirectoryError> {
            self.shared_storage_calls.fetch_add(1, Ordering::SeqCst);
            if self
                .fail_shared_storage_calls
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                    left.checked_sub(1)
                })
                .is_ok()
            {
                if let Some((clock, delta)) = &self.advance_clock_on_fail {
                    clock.fetch_add(*delta, Ordering::SeqCst);
                }
                return Err(DirectoryError::Storage(
                    cgka_traits::storage::StorageError::Backend(
                        "transient shared storage error".into(),
                    ),
                ));
            }
            self.inner.shared_storage()
        }

        fn directory_entry_changed(&self, account_id_hex: &str) {
            self.inner.directory_entry_changed(account_id_hex);
        }

        fn account_key_package_published(&self, account_id_hex: &str) {
            self.inner.account_key_package_published(account_id_hex);
        }
    }

    fn trace_evidence_transactions(
        shared: &SqliteSharedStorage,
        f: impl FnOnce(),
    ) -> (usize, usize, usize) {
        use rusqlite::trace::{TraceEvent, TraceEventCodes};
        use std::cell::RefCell;

        thread_local! {
            static STMTS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
        }
        STMTS.with(|stmts| stmts.borrow_mut().clear());
        shared
            .trace_queries_for_test(
                TraceEventCodes::SQLITE_TRACE_STMT,
                Some(|event: TraceEvent<'_>| {
                    if let TraceEvent::Stmt(_, sql) = event {
                        STMTS.with(|stmts| stmts.borrow_mut().push(sql.to_owned()));
                    }
                }),
            )
            .unwrap();
        f();
        shared
            .trace_queries_for_test(TraceEventCodes::empty(), None)
            .unwrap();

        let executed = STMTS.with(|stmts| stmts.take());
        let mut evidence_txs = 0;
        let mut replacement_inserts = 0;
        let mut barrier_inserts = 0;
        let mut in_tx = false;
        let mut tx_has_evidence = false;
        for sql in &executed {
            let trimmed = sql.trim();
            if trimmed.eq_ignore_ascii_case("BEGIN IMMEDIATE")
                || trimmed.eq_ignore_ascii_case("BEGIN DEFERRED")
                || trimmed.eq_ignore_ascii_case("BEGIN")
            {
                assert!(
                    !in_tx,
                    "unexpected nested transaction while tracing shared storage: {executed:?}"
                );
                in_tx = true;
                tx_has_evidence = false;
            } else if trimmed.starts_with("INSERT INTO directory_key_package_replacements") {
                assert!(
                    in_tx,
                    "replacement insert ran outside an explicit transaction: {executed:?}"
                );
                replacement_inserts += 1;
                tx_has_evidence = true;
            } else if trimmed.starts_with("INSERT INTO public_key_package_barriers") {
                assert!(
                    in_tx,
                    "barrier insert ran outside an explicit transaction: {executed:?}"
                );
                barrier_inserts += 1;
                tx_has_evidence = true;
            } else if trimmed.eq_ignore_ascii_case("COMMIT") {
                if tx_has_evidence {
                    evidence_txs += 1;
                }
                in_tx = false;
                tx_has_evidence = false;
            } else if trimmed.eq_ignore_ascii_case("ROLLBACK") {
                in_tx = false;
                tx_has_evidence = false;
            }
        }
        assert!(
            !in_tx,
            "unclosed shared-storage transaction after traced operation: {executed:?}"
        );
        (evidence_txs, replacement_inserts, barrier_inserts)
    }

    let temp = tempfile::tempdir().unwrap();
    let local_keys = Keys::generate();
    let local_author = local_keys.public_key().to_hex();
    let cache = DirectoryCache::open(
        temp.path().join("directory.sqlite3"),
        &storage_sqlite::SqlCipherKey::raw([0x39; 32]),
    )
    .unwrap();
    let shared = SqliteSharedStorage::in_memory().unwrap();
    let now = crate::unix_now_seconds();
    let test_clock = Arc::new(AtomicU64::new(now));
    let local_accounts_calls = Arc::new(AtomicUsize::new(0));
    let current_caches_calls = Arc::new(AtomicUsize::new(0));
    let shared_storage_calls = Arc::new(AtomicUsize::new(0));
    let fail_shared_storage_calls = Arc::new(AtomicUsize::new(0));
    let plane = MarmotRelayPlane::full_history();
    let directory = Directory::new(
        CountingResources {
            inner: Resources::new(
                local_author.clone(),
                "fixture",
                cache.clone(),
                shared.clone(),
            ),
            local_accounts_calls: local_accounts_calls.clone(),
            current_caches_calls: current_caches_calls.clone(),
            shared_storage_calls: shared_storage_calls.clone(),
            fail_shared_storage_calls: fail_shared_storage_calls.clone(),
            advance_clock_on_fail: Some((test_clock.clone(), 10)),
        },
        DirectoryConfig {
            test_clock: Some(test_clock),
            ..directory_config()
        },
        plane.clone(),
        DirectoryState::default(),
    );

    let mut authors = Vec::new();
    let mut keys_list = Vec::new();
    let mut kps = Vec::new();
    for i in 0..5 {
        let keys = Keys::generate();
        let author = keys.public_key().to_hex();
        let mut engine = engine_builder(&keys).build().unwrap();
        let kp = engine.fresh_key_package().unwrap();
        let signed = signed_key_package(&keys, kp, &format!("slot-{i}"), now - 100 + i, false);
        authors.push(author);
        keys_list.push(keys);
        kps.push((signed.id.to_hex(), key_package_record(&signed)));
    }

    // Seed pre-existing relay lists for `authors[0]` to prove skipping the redundant
    // `cached_relay_list_status` pre-read preserves cached relay lists during live KP ingest.
    let mut seeded_relay_lists = AccountRelayListStatus::empty();
    seeded_relay_lists.nip65.relays = vec!["wss://nip65.example".into()];
    seeded_relay_lists.nip65.read_relays = vec!["wss://nip65-read.example".into()];
    seeded_relay_lists.nip65.write_relays = vec!["wss://nip65-write.example".into()];
    seeded_relay_lists.nip65.created_at = now - 200;
    seeded_relay_lists.inbox.relays = vec!["wss://inbox.example".into()];
    seeded_relay_lists.inbox.created_at = now - 150;
    seeded_relay_lists.bootstrap_relays = vec!["wss://bootstrap.example".into()];
    seeded_relay_lists.refresh();
    directory
        .remember_directory_relay_lists(&authors[0], &seeded_relay_lists)
        .unwrap();

    // 1. Single live ingest must write replacement evidence once in one evidence transaction
    //    without an extra `cached_relay_list_status` pre-read (`2` shared_storage calls and
    //    `1` local_accounts / current_caches call, not 3 / 2 / 2).
    local_accounts_calls.store(0, Ordering::SeqCst);
    current_caches_calls.store(0, Ordering::SeqCst);
    shared_storage_calls.store(0, Ordering::SeqCst);
    let (evidence_txs, replacement_inserts, barrier_inserts) =
        trace_evidence_transactions(&shared, || {
            directory
                .ingest_directory_relay_event(kps[0].1.clone())
                .unwrap();
        });
    assert_eq!(local_accounts_calls.load(Ordering::SeqCst), 1);
    assert_eq!(current_caches_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        shared_storage_calls.load(Ordering::SeqCst),
        2,
        "single ingest_directory_relay_event must write replacement evidence without redundant pre-read"
    );
    assert_eq!(
        (evidence_txs, replacement_inserts, barrier_inserts),
        (1, 1, 0),
        "single ingest_directory_relay_event must write replacement evidence once in 1 transaction"
    );
    let projected0 = cache.entry(&authors[0]).unwrap().unwrap();
    assert_eq!(
        projected0.key_package.unwrap().key_package_event_id,
        kps[0].0
    );
    assert_eq!(
        projected0.relay_lists, seeded_relay_lists,
        "live KeyPackage ingest must preserve existing cached relay lists"
    );
    assert_eq!(
        shared
            .public_key_package_replacements(&authors[0])
            .unwrap()
            .len(),
        1
    );

    // 2. Batch live ingest commits all KeyPackage replacement evidence in one transaction
    //    (3 shared_storage calls total: 1 batch evidence + 2 per-event projections).
    local_accounts_calls.store(0, Ordering::SeqCst);
    current_caches_calls.store(0, Ordering::SeqCst);
    shared_storage_calls.store(0, Ordering::SeqCst);
    let (evidence_txs, replacement_inserts, barrier_inserts) =
        trace_evidence_transactions(&shared, || {
            directory.ingest_directory_relay_events(vec![kps[1].1.clone(), kps[2].1.clone()]);
        });
    assert_eq!(local_accounts_calls.load(Ordering::SeqCst), 2);
    assert_eq!(current_caches_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        shared_storage_calls.load(Ordering::SeqCst),
        3,
        "batched ingest_directory_relay_events must batch evidence into one transaction"
    );
    assert_eq!(
        (evidence_txs, replacement_inserts, barrier_inserts),
        (1, 2, 0),
        "batched ingest_directory_relay_events must commit both replacements in 1 transaction"
    );
    for idx in [1, 2] {
        assert_eq!(
            cache
                .entry(&authors[idx])
                .unwrap()
                .unwrap()
                .key_package
                .unwrap()
                .key_package_event_id,
            kps[idx].0
        );
        assert_eq!(
            shared
                .public_key_package_replacements(&authors[idx])
                .unwrap()
                .len(),
            1
        );
    }

    // 3. Batch containing a KeyPackage and a subsequent kind-5 deletion for that event commits both
    //    in one evidence transaction and clears the projected key package.
    let deletion = |index: usize, created_at| {
        let signed = EventBuilder::new(Kind::from(5), "")
            .tags([
                Tag::parse(["e", &kps[index].0]).unwrap(),
                Tag::parse(["k", &KIND_MARMOT_KEY_PACKAGE.to_string()]).unwrap(),
            ])
            .custom_created_at(Timestamp::from_secs(created_at))
            .finalize(&keys_list[index])
            .unwrap();
        RelayEventRecord {
            endpoints: vec![cgka_traits::TransportEndpoint("wss://relay.example".into())],
            event: NostrTransportEvent::from_nostr_event(&signed).unwrap(),
        }
    };
    let del3_record = deletion(3, now - 90);
    shared_storage_calls.store(0, Ordering::SeqCst);
    let (evidence_txs, replacement_inserts, barrier_inserts) =
        trace_evidence_transactions(&shared, || {
            directory.ingest_directory_relay_events(vec![kps[3].1.clone(), del3_record]);
        });
    assert_eq!(
        shared_storage_calls.load(Ordering::SeqCst),
        3,
        "batched KeyPackage + deletion ingest must share one evidence transaction"
    );
    assert_eq!(
        (evidence_txs, replacement_inserts, barrier_inserts),
        (1, 1, 1),
        "batched KeyPackage + deletion ingest must commit both evidence writes in 1 transaction"
    );
    assert!(
        cache
            .entry(&authors[3])
            .unwrap()
            .and_then(|entry| entry.key_package)
            .is_none(),
        "deletion barrier committed in the same batch must fence the deleted KeyPackage"
    );
    assert_eq!(
        shared
            .public_key_package_replacements(&authors[3])
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        shared
            .public_key_package_barriers(&authors[3])
            .unwrap()
            .len(),
        1
    );

    // 3b. A kind-5 deletion for a previously cached user (`authors[0]`) clears the cached
    //     KeyPackage on batch ingest (1 evidence transaction with 1 barrier write).
    let del0_record = deletion(0, now - 90);
    let (evidence_txs, replacement_inserts, barrier_inserts) =
        trace_evidence_transactions(&shared, || {
            directory.ingest_directory_relay_events(vec![del0_record]);
        });
    assert_eq!(
        (evidence_txs, replacement_inserts, barrier_inserts),
        (1, 0, 1),
        "kind-5 batch ingest must commit barrier evidence in 1 transaction"
    );
    assert!(
        cache
            .entry(&authors[0])
            .unwrap()
            .unwrap()
            .key_package
            .is_none(),
        "batch kind-5 deletion must clear previously cached KeyPackage"
    );

    // 4. Direct public `remember_directory_key_package` continues writing replacement evidence.
    let direct_keys = Keys::generate();
    let direct_author = direct_keys.public_key().to_hex();
    let mut direct_engine = engine_builder(&direct_keys).build().unwrap();
    let direct_kp = direct_engine.fresh_key_package().unwrap();
    let direct = signed_key_package(&direct_keys, direct_kp, "direct-slot", now - 50, false);
    let direct_event_id = direct.id.to_hex();
    let direct_fetched = key_package_from_record(key_package_record(&direct)).unwrap();
    directory
        .remember_directory_key_package(&direct_fetched)
        .unwrap();
    assert_eq!(
        shared
            .public_key_package_replacements(&direct_author)
            .unwrap()[0]
            .event_id_hex,
        direct_event_id
    );

    // 5. Transient batch `shared_storage()` failure falls back to per-event ingestion and stamps
    //    `observed_at` when each evidence write begins (here `now + 10` after clock advance).
    let del1_record = deletion(1, now - 85);
    fail_shared_storage_calls.store(1, Ordering::SeqCst);
    directory.ingest_directory_relay_events(vec![kps[4].1.clone(), del1_record]);
    let repl4 = shared.public_key_package_replacements(&authors[4]).unwrap();
    assert_eq!(repl4.len(), 1);
    assert_eq!(
        repl4[0].observed_at,
        now + 10,
        "fallback evidence write must stamp commit-time observed_at"
    );
    assert_eq!(
        cache
            .entry(&authors[4])
            .unwrap()
            .unwrap()
            .key_package
            .unwrap()
            .key_package_event_id,
        kps[4].0
    );
    let barriers1 = shared.public_key_package_barriers(&authors[1]).unwrap();
    assert_eq!(barriers1.len(), 1);
    assert_eq!(
        barriers1[0].observed_at,
        now + 10,
        "fallback deletion barrier write must stamp commit-time observed_at"
    );
    assert!(
        cache
            .entry(&authors[1])
            .unwrap()
            .unwrap()
            .key_package
            .is_none(),
        "fallback kind-5 deletion must clear cached KeyPackage for other author"
    );

    cache.close().unwrap();
    shared.close().unwrap();
    plane.shutdown().await;
}

#[tokio::test]
async fn directory_sync_plan_reads_only_ids_without_loading_follows_or_json() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::cell::RefCell;

    thread_local! {
        static CACHE_STMTS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
        static SHARED_STMTS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    let temp = tempfile::tempdir().unwrap();
    let local_author = "10".repeat(32);
    let cache = DirectoryCache::open(
        temp.path().join("directory.sqlite3"),
        &storage_sqlite::SqlCipherKey::raw([0x3b; 32]),
    )
    .unwrap();
    let shared = SqliteSharedStorage::in_memory().unwrap();
    let plane = MarmotRelayPlane::full_history();
    let directory = Directory::new(
        Resources::new(local_author.clone(), "local", cache.clone(), shared.clone()),
        DirectoryConfig {
            default_relays: vec![cgka_traits::TransportEndpoint("wss://relay.example".into())],
            ..directory_config()
        },
        plane.clone(),
        DirectoryState::default(),
    );

    let cache_user = "20".repeat(32);
    let uppercase_shared_user = "AB".repeat(32);
    let lowercase_shared_user = uppercase_shared_user.to_ascii_lowercase();
    let unpromoted_user = "30".repeat(32);

    directory
        .save_directory_entry(&UserDirectoryRecord {
            account_id_hex: cache_user.clone(),
            npub: npub_for_account_id(&cache_user).unwrap(),
            local_account: None,
            profile: Some(UserProfileMetadata {
                name: Some("Cache User".into()),
                created_at: 100,
                ..Default::default()
            }),
            follows: vec!["40".repeat(32)],
            follow_source_relays: vec!["wss://relay.example".into()],
            follows_created_at: 100,
            relay_lists: AccountRelayListStatus::empty(),
            key_package: None,
        })
        .unwrap();
    cache
        .remember_search_graph_follows(
            &unpromoted_user,
            &npub_for_account_id(&unpromoted_user).unwrap(),
            &["50".repeat(32)],
            200,
            false,
        )
        .unwrap();
    shared
        .put_public_directory_user(&PublicDirectoryUserRecord {
            account_id_hex: uppercase_shared_user,
            npub: npub_for_account_id(&lowercase_shared_user).unwrap(),
            profile_json: Some("not-valid-json".into()),
            relay_lists_json: "not-valid-json".into(),
            key_package_json: None,
            event_id_hex: None,
            event_kind: None,
            event_created_at: None,
            follows: vec!["60".repeat(32)],
            follows_created_at: 100,
        })
        .unwrap();
    cache
        .lock()
        .unwrap()
        .execute("UPDATE directory_users SET relay_lists_json = 'broken'", [])
        .unwrap();

    CACHE_STMTS.with(|stmts| stmts.borrow_mut().clear());
    SHARED_STMTS.with(|stmts| stmts.borrow_mut().clear());
    cache
        .lock()
        .unwrap()
        .trace_v2(
            TraceEventCodes::SQLITE_TRACE_STMT,
            Some(|event: TraceEvent<'_>| {
                if let TraceEvent::Stmt(_, sql) = event {
                    CACHE_STMTS.with(|stmts| stmts.borrow_mut().push(sql.to_owned()));
                }
            }),
        )
        .unwrap();
    shared
        .trace_queries_for_test(
            TraceEventCodes::SQLITE_TRACE_STMT,
            Some(|event: TraceEvent<'_>| {
                if let TraceEvent::Stmt(_, sql) = event {
                    SHARED_STMTS.with(|stmts| stmts.borrow_mut().push(sql.to_owned()));
                }
            }),
        )
        .unwrap();

    let plan = directory.directory_sync_plan().unwrap();

    cache
        .lock()
        .unwrap()
        .trace_v2(TraceEventCodes::empty(), None::<fn(TraceEvent<'_>)>)
        .unwrap();
    shared
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();

    for (db_name, stmts) in [
        ("cache", CACHE_STMTS.with(|stmts| stmts.take())),
        ("shared", SHARED_STMTS.with(|stmts| stmts.take())),
    ] {
        assert_eq!(stmts.len(), 1, "{db_name} expected 1 statement: {stmts:?}");
        for sql in &stmts {
            for forbidden in [
                "directory_user_follows",
                "directory_follow_source_relays",
                "directory_search_graph_users",
                "profile_json",
                "relay_lists_json",
                "key_package_json",
            ] {
                assert!(
                    !sql.contains(forbidden),
                    "{db_name} query for directory_sync_plan must not touch {forbidden}: {sql}"
                );
            }
        }
    }

    let expected_plan = crate::plan_directory_sync(
        vec![cgka_traits::TransportEndpoint("wss://relay.example".into())],
        vec![local_author.clone()],
        vec![local_author, cache_user, lowercase_shared_user],
        None,
    );
    assert_eq!(plan, expected_plan);
    assert_eq!(plan.watched_user_count, 3);
    assert!(
        !plan
            .batches
            .iter()
            .any(|batch| batch.authors.contains(&unpromoted_user)),
        "un-promoted search-graph users must stay out of directory_sync_plan"
    );

    cache.close().unwrap();
    shared.close().unwrap();
    plane.shutdown().await;
}

#[tokio::test]
async fn ingest_verified_directory_relay_events_enforces_freshness_while_raw_ingest_rejects_forgery()
 {
    use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Timestamp};
    use std::sync::atomic::AtomicU64;
    use transport_nostr_peeler::NostrTransportEvent;

    let temp = tempfile::tempdir().unwrap();
    let local_author = "10".repeat(32);
    let cache = DirectoryCache::open(
        temp.path().join("directory.sqlite3"),
        &storage_sqlite::SqlCipherKey::raw([0x3c; 32]),
    )
    .unwrap();
    let shared = SqliteSharedStorage::in_memory().unwrap();
    let now = crate::unix_now_seconds();
    let test_clock = Arc::new(AtomicU64::new(now));
    let plane = MarmotRelayPlane::full_history();
    let directory = Directory::new(
        Resources::new(local_author, "local", cache.clone(), shared.clone()),
        DirectoryConfig {
            test_clock: Some(test_clock),
            ..directory_config()
        },
        plane.clone(),
        DirectoryState::default(),
    );

    let endpoint = cgka_traits::TransportEndpoint("wss://relay.example".into());

    let future_keys = Keys::generate();
    let future_author = future_keys.public_key().to_hex();
    let future_profile = EventBuilder::new(Kind::Metadata, r#"{"name":"future"}"#)
        .custom_created_at(Timestamp::from_secs(now + 120))
        .finalize(&future_keys)
        .unwrap();
    let future_verified = transport_nostr::VerifiedDirectoryRelayEventRecord::try_from_nostr_event(
        vec![endpoint.clone()],
        &future_profile,
    )
    .unwrap();
    directory.ingest_verified_directory_relay_events(vec![future_verified]);
    assert!(
        cache.entry(&future_author).unwrap().is_none(),
        "pre-verified batch ingest must still enforce freshness bounds"
    );

    let valid_keys = Keys::generate();
    let valid_author = valid_keys.public_key().to_hex();
    let valid_profile = EventBuilder::new(Kind::Metadata, r#"{"name":"verified"}"#)
        .custom_created_at(Timestamp::from_secs(now))
        .finalize(&valid_keys)
        .unwrap();
    let valid_verified = transport_nostr::VerifiedDirectoryRelayEventRecord::try_from_nostr_event(
        vec![endpoint.clone()],
        &valid_profile,
    )
    .unwrap();
    directory.ingest_verified_directory_relay_events(vec![valid_verified]);
    assert_eq!(
        cache
            .entry(&valid_author)
            .unwrap()
            .and_then(|entry| entry.profile)
            .and_then(|profile| profile.name),
        Some("verified".to_owned())
    );

    // Raw batch ingestion (`ingest_directory_relay_events`, used by recovery
    // fetches and unverified callers) must still reject forged events.
    let mut forged_event = NostrTransportEvent::from_nostr_event(&valid_profile).unwrap();
    forged_event.content = r#"{"name":"raw-forged"}"#.into();
    forged_event.created_at = now + 1;
    let forged_raw = RelayEventRecord {
        endpoints: vec![endpoint],
        event: forged_event,
    };
    directory.ingest_directory_relay_events(vec![forged_raw]);
    assert_eq!(
        cache
            .entry(&valid_author)
            .unwrap()
            .and_then(|entry| entry.profile)
            .and_then(|profile| profile.name),
        Some("verified".to_owned()),
        "raw batch ingest must reject tampered events even when fresh"
    );

    cache.close().unwrap();
    shared.close().unwrap();
    plane.shutdown().await;
}

#[tokio::test]
async fn clock_correction_hides_future_cached_relay_lists_and_allows_eligible_replacement() {
    use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Tag, Timestamp};
    use std::sync::atomic::{AtomicU64, Ordering};
    use transport_nostr_peeler::NostrTransportEvent;

    let temp = tempfile::tempdir().unwrap();
    let local_author = "11".repeat(32);
    let cache = DirectoryCache::open(
        temp.path().join("directory.sqlite3"),
        &storage_sqlite::SqlCipherKey::raw([0x3d; 32]),
    )
    .unwrap();
    let shared = SqliteSharedStorage::in_memory().unwrap();
    let fast_now = 2_000_000_000u64;
    let corrected_now = fast_now - 10_000;
    let test_clock = Arc::new(AtomicU64::new(fast_now));
    let plane = MarmotRelayPlane::full_history();
    let directory = Directory::new(
        Resources {
            account: DirectoryAccount {
                account_id_hex: local_author,
                label: "local".into(),
                local_signing: true,
                active_signing: true,
            },
            cache: cache.clone(),
            shared: shared.clone(),
            changed: None,
            opening_shared: None,
        },
        DirectoryConfig {
            directory_relays: vec![],
            default_relays: vec![],
            discovery_indexers: vec![],
            max_future_skew: Duration::from_secs(60),
            open_ranking: None,
            fallback_seeds: vec![],
            http_builder: Ok,
            test_clock: Some(test_clock.clone()),
        },
        plane.clone(),
        DirectoryState::default(),
    );

    let keys = Keys::generate();
    let author = keys.public_key().to_hex();
    let endpoint = cgka_traits::TransportEndpoint("wss://relay.example".into());
    let sign_list = |kind: u16, tag: Vec<String>, created_at: u64| {
        let event = EventBuilder::new(Kind::from(kind), "")
            .tags(vec![Tag::parse(tag).unwrap()])
            .custom_created_at(Timestamp::from_secs(created_at))
            .finalize(&keys)
            .unwrap();
        RelayEventRecord {
            endpoints: vec![endpoint.clone()],
            event: NostrTransportEvent::from_nostr_event(&event).unwrap(),
        }
    };

    // 1. Ingest while the local clock is ahead of real time.
    directory
        .ingest_directory_relay_event(sign_list(
            10002,
            vec!["r".into(), "wss://future-nip65.example".into()],
            fast_now,
        ))
        .unwrap();
    directory
        .ingest_directory_relay_event(sign_list(
            10050,
            vec!["relay".into(), "wss://future-inbox.example".into()],
            fast_now,
        ))
        .unwrap();
    let initial = directory.cached_relay_list_status(&author).unwrap();
    assert_eq!(initial.nip65.relays, vec!["wss://future-nip65.example"]);
    assert_eq!(initial.inbox.relays, vec!["wss://future-inbox.example"]);

    // 2. Step the local clock back so the stored records are now future-dated.
    test_clock.store(corrected_now, Ordering::SeqCst);
    let after_correction = directory.cached_relay_list_status(&author).unwrap();
    assert_eq!(
        after_correction.nip65.created_at, 0,
        "future-dated cached NIP-65 must not be returned after clock correction"
    );
    assert!(after_correction.nip65.relays.is_empty());
    assert_eq!(
        after_correction.inbox.created_at, 0,
        "future-dated cached inbox must not be returned after clock correction"
    );
    assert!(after_correction.inbox.relays.is_empty());
    assert!(
        directory
            .has_stored_inbox_relay_list_for_account_id(&author)
            .unwrap(),
        "stored inbox observation evidence must remain visible to auto-inbox guards"
    );

    // 2b. An unrelated directory update (e.g. profile metadata) must not erase
    // the stored future-dated relay lists from either tier.
    let profile_event = EventBuilder::new(Kind::Metadata, r#"{"name":"Alice"}"#)
        .custom_created_at(Timestamp::from_secs(corrected_now - 10))
        .finalize(&keys)
        .unwrap();
    directory
        .ingest_directory_relay_event(RelayEventRecord {
            endpoints: vec![endpoint.clone()],
            event: NostrTransportEvent::from_nostr_event(&profile_event).unwrap(),
        })
        .unwrap();
    assert!(
        directory
            .has_stored_inbox_relay_list_for_account_id(&author)
            .unwrap(),
        "unrelated profile update must preserve stored future-dated inbox evidence"
    );
    assert_eq!(
        directory
            .cached_relay_list_status(&author)
            .unwrap()
            .inbox
            .created_at,
        0,
        "reads must continue hiding the future-dated inbox list after profile update"
    );

    // 3. Ingest eligible records with a strictly lower timestamp; they must
    // replace the now-ineligible future records in both shared and cache tiers.
    let eligible_ts = corrected_now - 30;
    directory
        .ingest_directory_relay_event(sign_list(
            10002,
            vec!["r".into(), "wss://eligible-nip65.example".into()],
            eligible_ts,
        ))
        .unwrap();
    directory
        .ingest_directory_relay_event(sign_list(
            10050,
            vec!["relay".into(), "wss://eligible-inbox.example".into()],
            eligible_ts,
        ))
        .unwrap();

    let replaced = directory.cached_relay_list_status(&author).unwrap();
    assert_eq!(replaced.nip65.created_at, eligible_ts);
    assert_eq!(replaced.nip65.relays, vec!["wss://eligible-nip65.example"]);
    assert_eq!(replaced.inbox.created_at, eligible_ts);
    assert_eq!(replaced.inbox.relays, vec!["wss://eligible-inbox.example"]);

    let raw_cached = cache.entry(&author).unwrap().unwrap();
    assert_eq!(raw_cached.relay_lists.nip65.created_at, eligible_ts);
    assert_eq!(raw_cached.relay_lists.inbox.created_at, eligible_ts);
    let raw_shared =
        user_directory_record_from_public(shared.public_directory_user(&author).unwrap().unwrap())
            .unwrap();
    assert_eq!(raw_shared.relay_lists.nip65.created_at, eligible_ts);
    assert_eq!(raw_shared.relay_lists.inbox.created_at, eligible_ts);

    // 4. Cross-tier fallback: if account cache holds a future-dated inbox list
    // while shared storage holds an eligible one, reading prefers the eligible
    // one, an unrelated profile update preserves (and heals) the eligible one
    // instead of propagating the future-dated cache row, and an older eligible
    // inbox event cannot displace the newer eligible shared list.
    let mut poisoned_cache = raw_cached.clone();
    poisoned_cache.relay_lists.inbox.created_at = fast_now;
    poisoned_cache.relay_lists.inbox.relays = vec!["wss://poisoned-cache.example".into()];
    poisoned_cache.relay_lists.refresh();
    cache.put(&poisoned_cache).unwrap();

    let cross_tier = directory.cached_relay_list_status(&author).unwrap();
    assert_eq!(cross_tier.inbox.created_at, eligible_ts);
    assert_eq!(
        cross_tier.inbox.relays,
        vec!["wss://eligible-inbox.example"]
    );

    let newer_profile = EventBuilder::new(Kind::Metadata, r#"{"name":"Alice 2"}"#)
        .custom_created_at(Timestamp::from_secs(corrected_now - 5))
        .finalize(&keys)
        .unwrap();
    directory
        .ingest_directory_relay_event(RelayEventRecord {
            endpoints: vec![endpoint.clone()],
            event: NostrTransportEvent::from_nostr_event(&newer_profile).unwrap(),
        })
        .unwrap();
    let after_profile = directory.cached_relay_list_status(&author).unwrap();
    assert_eq!(after_profile.inbox.created_at, eligible_ts);
    assert_eq!(
        after_profile.inbox.relays,
        vec!["wss://eligible-inbox.example"]
    );
    assert_eq!(
        cache
            .entry(&author)
            .unwrap()
            .unwrap()
            .relay_lists
            .inbox
            .created_at,
        eligible_ts
    );

    // Re-poison the account cache and ingest an older eligible inbox event:
    // the newer eligible shared list must survive both tiers.
    cache.put(&poisoned_cache).unwrap();
    directory
        .ingest_directory_relay_event(sign_list(
            10050,
            vec!["relay".into(), "wss://older-eligible-inbox.example".into()],
            eligible_ts - 10,
        ))
        .unwrap();
    let after_older = directory.cached_relay_list_status(&author).unwrap();
    assert_eq!(after_older.inbox.created_at, eligible_ts);
    assert_eq!(
        after_older.inbox.relays,
        vec!["wss://eligible-inbox.example"]
    );
    let shared_after_older =
        user_directory_record_from_public(shared.public_directory_user(&author).unwrap().unwrap())
            .unwrap();
    assert_eq!(shared_after_older.relay_lists.inbox.created_at, eligible_ts);
    assert_eq!(
        shared_after_older.relay_lists.inbox.relays,
        vec!["wss://eligible-inbox.example"]
    );

    cache.close().unwrap();
    shared.close().unwrap();
    plane.shutdown().await;
}

#[tokio::test]
async fn profiles_for_account_ids_with_handles_matches_unbatched_and_bounds_sql_statements() {
    use nostr::prelude::Keys;
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::cell::RefCell;

    thread_local! {
        static CACHE0_STMTS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
        static CACHE1_STMTS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
        static SHARED_STMTS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    let temp = tempfile::tempdir().unwrap();
    let local_author = "10".repeat(32);
    let cache0 = DirectoryCache::open(
        temp.path().join("cache0.sqlite3"),
        &storage_sqlite::SqlCipherKey::raw([0x41; 32]),
    )
    .unwrap();
    let cache1 = DirectoryCache::open(
        temp.path().join("cache1.sqlite3"),
        &storage_sqlite::SqlCipherKey::raw([0x42; 32]),
    )
    .unwrap();
    let shared = SqliteSharedStorage::in_memory().unwrap();
    let plane = MarmotRelayPlane::full_history();
    let directory = Directory::new(
        Resources::new(local_author, "local", cache0.clone(), shared.clone()),
        directory_config(),
        plane.clone(),
        DirectoryState::default(),
    );

    let make_record = |id: &str, name: Option<&str>, created_at: u64| UserDirectoryRecord {
        account_id_hex: id.to_owned(),
        npub: npub_for_account_id_lossy(id),
        local_account: None,
        profile: name.map(|name| {
            // Attach large attacker-controlled `extra` JSON fields to verify compact
            // batch hydration parses and discards them without retaining unused bytes.
            let extra = (0..16)
                .map(|idx| {
                    (
                        format!("extra_{idx:02}"),
                        serde_json::Value::String("x".repeat(2048)),
                    )
                })
                .collect();
            UserProfileMetadata {
                name: Some(format!("handle-{name}")),
                display_name: Some(name.to_owned()),
                about: Some("a".repeat(2048)),
                picture: Some(format!("https://example.com/{name}.png")),
                banner: Some("https://example.com/banner.png".to_owned()),
                nip05: Some(format!("{name}@example.com")),
                lud16: Some(format!("{name}@pay.example.com")),
                created_at,
                source_relays: vec!["wss://relay.example".to_owned()],
                extra,
            }
        }),
        follows: vec!["99".repeat(32)],
        follow_source_relays: vec!["wss://relay.example".to_owned()],
        follows_created_at: created_at,
        relay_lists: AccountRelayListStatus::empty(),
        key_package: None,
    };

    // Valid secp256k1 pubkeys so unbatched `hydrate_directory_record` succeeds for every row.
    let ids: Vec<String> = (0..10)
        .map(|_| Keys::generate().public_key().to_hex())
        .collect();
    // 0: cache0 newer than shared (cache0 wins)
    cache0
        .put(&make_record(&ids[0], Some("c0-new"), 20))
        .unwrap();
    cache1
        .put(&make_record(&ids[0], Some("c1-newer"), 50))
        .unwrap();
    shared
        .put_public_directory_user(
            &public_directory_user_record(&make_record(&ids[0], Some("sh-old"), 10)).unwrap(),
        )
        .unwrap();
    // 1: cache0 equal timestamp with shared (cache0 wins tie)
    cache0
        .put(&make_record(&ids[1], Some("c0-tie"), 30))
        .unwrap();
    shared
        .put_public_directory_user(
            &public_directory_user_record(&make_record(&ids[1], Some("sh-tie"), 30)).unwrap(),
        )
        .unwrap();
    // 2: shared strictly newer than cache0 (shared wins)
    cache0
        .put(&make_record(&ids[2], Some("c0-old"), 30))
        .unwrap();
    shared
        .put_public_directory_user(
            &public_directory_user_record(&make_record(&ids[2], Some("sh-new"), 31)).unwrap(),
        )
        .unwrap();
    // 3: cache0 row with profile=None shadows cache1 profile; no shared -> None
    cache0.put(&make_record(&ids[3], None, 0)).unwrap();
    cache1
        .put(&make_record(&ids[3], Some("c1-shadowed"), 50))
        .unwrap();
    // 4: cache0 row with profile=None shadows cache1; shared profile fills in
    cache0.put(&make_record(&ids[4], None, 0)).unwrap();
    cache1
        .put(&make_record(&ids[4], Some("c1-shadowed"), 50))
        .unwrap();
    shared
        .put_public_directory_user(
            &public_directory_user_record(&make_record(&ids[4], Some("sh-fill"), 1)).unwrap(),
        )
        .unwrap();
    // 5: absent in cache0, present in cache1 (tie with shared -> cache1 wins)
    cache1
        .put(&make_record(&ids[5], Some("c1-tie"), 40))
        .unwrap();
    shared
        .put_public_directory_user(
            &public_directory_user_record(&make_record(&ids[5], Some("sh-tie"), 40)).unwrap(),
        )
        .unwrap();
    // 6: absent in cache0, present in cache1, shared strictly newer -> shared wins
    cache1
        .put(&make_record(&ids[6], Some("c1-old"), 40))
        .unwrap();
    shared
        .put_public_directory_user(
            &public_directory_user_record(&make_record(&ids[6], Some("sh-newer"), 41)).unwrap(),
        )
        .unwrap();
    // 7: shared-only profile
    shared
        .put_public_directory_user(
            &public_directory_user_record(&make_record(&ids[7], Some("sh-only"), 15)).unwrap(),
        )
        .unwrap();
    // 8: shared row with profile=None -> None
    shared
        .put_public_directory_user(
            &public_directory_user_record(&make_record(&ids[8], None, 0)).unwrap(),
        )
        .unwrap();
    // 9: missing everywhere -> None

    let caches = [cache0.clone(), cache1.clone()];
    let local_accounts = HashMap::new();

    // Compare batched result against unbatched per-identity oracle (including duplicates & unsorted).
    let mut query_ids = ids.clone();
    query_ids.reverse();
    query_ids.push(ids[0].clone());
    query_ids.push(ids[5].clone());

    assert!(
        directory
            .profile_summaries_for_account_ids_with_handles(&[], &caches, &shared)
            .unwrap()
            .is_empty()
    );

    let batched = directory
        .profile_summaries_for_account_ids_with_handles(&query_ids, &caches, &shared)
        .unwrap();
    for id in &ids {
        let expected = directory
            .directory_entry_for_account_id_with_handles(id, &caches, &shared, &local_accounts)
            .unwrap()
            .and_then(|entry| entry.profile)
            .map(|profile| DirectoryProfileSummary::from(&profile));
        assert_eq!(
            batched.get(id),
            expected.as_ref(),
            "profile summary mismatch for {id}"
        );
    }
    // Compact summaries never retain `about`, `banner`, `nip05`, `lud16`, `source_relays`, or `extra`.
    assert!(
        std::mem::size_of::<DirectoryProfileSummary>() < std::mem::size_of::<UserProfileMetadata>()
    );
    assert_eq!(
        batched[&ids[0]],
        DirectoryProfileSummary {
            name: Some("handle-c0-new".to_owned()),
            display_name: Some("c0-new".to_owned()),
            picture: Some("https://example.com/c0-new.png".to_owned()),
            created_at: 20,
        }
    );

    // Corrupt unrelated columns to prove batched profile hydration never decodes them.
    cache0
        .lock()
        .unwrap()
        .execute("UPDATE directory_users SET relay_lists_json = 'broken'", [])
        .unwrap();
    let mut broken_shared =
        public_directory_user_record(&make_record(&ids[7], Some("sh-only"), 15)).unwrap();
    broken_shared.relay_lists_json = "broken".to_owned();
    shared.put_public_directory_user(&broken_shared).unwrap();

    // Trace SQL statements across both caches and shared storage for 10 IDs vs 1,000 IDs (2 chunks).
    let trace_batch = |batch_ids: &[String]| -> (Vec<String>, Vec<String>, Vec<String>) {
        CACHE0_STMTS.with(|s| s.borrow_mut().clear());
        CACHE1_STMTS.with(|s| s.borrow_mut().clear());
        SHARED_STMTS.with(|s| s.borrow_mut().clear());
        cache0
            .trace_queries_for_test(
                TraceEventCodes::SQLITE_TRACE_STMT,
                Some(|event: TraceEvent<'_>| {
                    if let TraceEvent::Stmt(_, sql) = event {
                        CACHE0_STMTS.with(|s| s.borrow_mut().push(sql.to_owned()));
                    }
                }),
            )
            .unwrap();
        cache1
            .trace_queries_for_test(
                TraceEventCodes::SQLITE_TRACE_STMT,
                Some(|event: TraceEvent<'_>| {
                    if let TraceEvent::Stmt(_, sql) = event {
                        CACHE1_STMTS.with(|s| s.borrow_mut().push(sql.to_owned()));
                    }
                }),
            )
            .unwrap();
        shared
            .trace_queries_for_test(
                TraceEventCodes::SQLITE_TRACE_STMT,
                Some(|event: TraceEvent<'_>| {
                    if let TraceEvent::Stmt(_, sql) = event {
                        SHARED_STMTS.with(|s| s.borrow_mut().push(sql.to_owned()));
                    }
                }),
            )
            .unwrap();

        let result = directory
            .profile_summaries_for_account_ids_with_handles(batch_ids, &caches, &shared)
            .unwrap();
        assert_eq!(result.len(), batched.len());

        cache0
            .trace_queries_for_test(TraceEventCodes::empty(), None)
            .unwrap();
        cache1
            .trace_queries_for_test(TraceEventCodes::empty(), None)
            .unwrap();
        shared
            .trace_queries_for_test(TraceEventCodes::empty(), None)
            .unwrap();

        (
            CACHE0_STMTS.with(|s| s.take()),
            CACHE1_STMTS.with(|s| s.take()),
            SHARED_STMTS.with(|s| s.take()),
        )
    };

    let (c0_small, c1_small, sh_small) = trace_batch(&ids);
    assert_eq!(c0_small.len(), 1, "cache0 small batch: {c0_small:?}");
    assert_eq!(c1_small.len(), 1, "cache1 small batch: {c1_small:?}");
    assert_eq!(sh_small.len(), 1, "shared small batch: {sh_small:?}");

    let mut large_ids = ids.clone();
    large_ids.extend((1..=990).map(|i| format!("{i:064x}")));
    assert_eq!(large_ids.len(), 1000);
    let (c0_large, c1_large, sh_large) = trace_batch(&large_ids);
    // 1,000 IDs split into 2 SQLite IN(...) chunks (900 + 100), not 1,000 queries.
    assert_eq!(c0_large.len(), 2, "cache0 large batch: {c0_large:?}");
    assert_eq!(c1_large.len(), 2, "cache1 large batch: {c1_large:?}");
    assert_eq!(sh_large.len(), 2, "shared large batch: {sh_large:?}");

    for sql in c0_small
        .iter()
        .chain(&c1_small)
        .chain(&sh_small)
        .chain(&c0_large)
        .chain(&c1_large)
        .chain(&sh_large)
    {
        for forbidden in [
            "directory_user_follows",
            "directory_follow_source_relays",
            "directory_key_package_replacements",
            "public_key_package_barriers",
            "relay_lists_json",
            "key_package_json",
        ] {
            assert!(
                !sql.contains(forbidden),
                "batched profile query must not reference {forbidden}: {sql}"
            );
        }
    }

    cache0.close().unwrap();
    cache1.close().unwrap();
    shared.close().unwrap();
    plane.shutdown().await;
}
