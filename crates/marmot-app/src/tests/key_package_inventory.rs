use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use cgka_engine::key_package::key_package_metadata;
use cgka_traits::engine::KeyPackage;
use cgka_traits::{MemberId, TransportEndpoint};
use marmot_account::{AccountHome, AccountSummary};
use transport_nostr_adapter::{
    KIND_MARMOT_INBOX_RELAY_LIST, KIND_MARMOT_KEY_PACKAGE, KIND_NIP65_RELAY_LIST,
};
use transport_nostr_peeler::NostrTransportEvent;

use super::{
    MemberResolutionDirectoryFetcher, ScriptedPushRelayClient, fresh_key_package_for_account,
    key_package_cache_exists, write_key_package_cache,
};
use crate::AccountKeyPackageInventoryEntry;
use crate::client::boxed;
use crate::runtime::{AccountSetupReadiness, AccountSetupRequest, SignOutOptions};
use crate::{
    AccountKeyPackageLocalState, MarmotApp, MarmotAppConfig, MarmotAppRuntime, MarmotRelayPlane,
};

const DIRECTORY: &str = "wss://directory.example";
const SLOT: &str = "stable-slot";
const OTHER_SLOT: &str = "other-slot";

fn endpoint(url: &str) -> TransportEndpoint {
    TransportEndpoint(url.to_owned())
}

pub(crate) fn key_package_event(
    account: &AccountSummary,
    key_package: KeyPackage,
    slot_id: &str,
    created_at: u64,
) -> NostrTransportEvent {
    super::package_publication(
        hex::decode(&account.account_id_hex).unwrap(),
        key_package,
        slot_id.to_owned(),
        DIRECTORY,
    )
    .to_event_at(created_at)
    .unwrap()
}

fn invalidate_key_package_event(mut event: NostrTransportEvent) -> NostrTransportEvent {
    if let Some(tag) = event.tags.iter_mut().find(|tag| {
        tag.first()
            .is_some_and(|name| name == "mls_protocol_version")
    }) {
        *tag = vec!["mls_protocol_version".into(), "9.9".into()];
    }
    event
}

fn relay_list_events(account_id_hex: &str, relays: &[&str]) -> Vec<NostrTransportEvent> {
    let nip65_tags = relays
        .iter()
        .map(|relay| vec!["r".into(), (*relay).into(), "write".into()])
        .collect();
    vec![
        NostrTransportEvent::new_unsigned(
            account_id_hex.to_owned(),
            KIND_NIP65_RELAY_LIST,
            nip65_tags,
            String::new(),
            &cgka_traits::SystemWallClock,
        ),
        NostrTransportEvent::new_unsigned(
            account_id_hex.to_owned(),
            KIND_MARMOT_INBOX_RELAY_LIST,
            vec![vec!["relay".into(), relays[0].into()]],
            String::new(),
            &cgka_traits::SystemWallClock,
        ),
    ]
}

fn seed_fetcher(
    fetcher: &MemberResolutionDirectoryFetcher,
    account: &AccountSummary,
    events: Vec<NostrTransportEvent>,
    relays: &[&str],
) {
    let mut all = relay_list_events(&account.account_id_hex, relays);
    all.extend(events);
    *fetcher.events.lock().unwrap() = all;
}

fn seed_fetcher_by_endpoint(
    fetcher: &MemberResolutionDirectoryFetcher,
    account: &AccountSummary,
    mut by_endpoint: HashMap<String, Vec<NostrTransportEvent>>,
    relays: &[&str],
) {
    let lists = relay_list_events(&account.account_id_hex, relays);
    for events in by_endpoint.values_mut() {
        events.splice(0..0, lists.iter().cloned());
    }
    *fetcher.events_by_endpoint.lock().unwrap() = by_endpoint;
}

fn assert_key_package_queries_use_limit_12(fetcher: &MemberResolutionDirectoryFetcher) {
    let requests = fetcher.requests.lock().unwrap();
    let mut queries = requests
        .iter()
        .flat_map(|request| request.queries.iter())
        .filter(|query| query.kind == KIND_MARMOT_KEY_PACKAGE)
        .peekable();
    assert!(
        queries.peek().is_some(),
        "listing must issue a KeyPackage directory query"
    );
    assert!(
        queries.all(|query| query.limit == 12),
        "KeyPackage queries must keep the existing fetch budget"
    );
}

fn kind5_targets(relay: &ScriptedPushRelayClient) -> Vec<String> {
    relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|event| event.kind == 5)
        .filter_map(|event| event.tag_value("e").map(str::to_owned))
        .collect()
}

fn inventory_app(
    app: MarmotApp,
    relay: &Arc<ScriptedPushRelayClient>,
    fetcher: &Arc<MemberResolutionDirectoryFetcher>,
) -> MarmotApp {
    let mut app = app.with_test_relay_client(relay.clone());
    app.inner_mut().relay_plane = MarmotRelayPlane::new_with_directory_fetcher_for_test(
        Some(Duration::from_secs(120)),
        relay.clone(),
        fetcher.clone(),
        false,
    );
    app
}

fn inventory_fixture() -> (
    tempfile::TempDir,
    MarmotApp,
    AccountSummary,
    Arc<MemberResolutionDirectoryFetcher>,
    Arc<ScriptedPushRelayClient>,
) {
    let directory = tempfile::tempdir().unwrap();
    let home = AccountHome::open(directory.path());
    let account = home.create_account("inventory").unwrap();
    let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = inventory_app(
        MarmotApp::with_relay(directory.path(), DIRECTORY),
        &relay,
        &fetcher,
    );
    (directory, app, account, fetcher, relay)
}

fn same_slot_events(
    app: &MarmotApp,
    account: &AccountSummary,
) -> impl Future<Output = [NostrTransportEvent; 3]> {
    boxed(move || async move {
        let fresh = || boxed(|| fresh_key_package_for_account(app, account, false));
        let older_pkg = fresh().await;
        let newer_pkg = fresh().await;
        let other_pkg = fresh().await;

        [
            key_package_event(account, older_pkg, SLOT, 10),
            key_package_event(account, newer_pkg, SLOT, 20),
            key_package_event(account, other_pkg, OTHER_SLOT, 15),
        ]
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_key_package_records_collapses_lagging_relay_events() {
    let (_dir, app, account, fetcher, relay) = inventory_fixture();
    let [older, newer, other] = same_slot_events(&app, &account).await;
    let invalid = invalidate_key_package_event(key_package_event(
        &account,
        fresh_key_package_for_account(&app, &account, false).await,
        SLOT,
        30,
    ));
    seed_fetcher(
        &fetcher,
        &account,
        vec![
            older.clone(),
            newer.clone(),
            other.clone(),
            invalid,
            newer.clone(),
        ],
        &[DIRECTORY],
    );

    let listing = app
        .account_key_package_records(&account.label, vec![endpoint(DIRECTORY)], Vec::new())
        .await
        .unwrap();
    let history = app
        .account_key_package_relay_events(&account.label, vec![endpoint(DIRECTORY)])
        .await
        .unwrap();
    assert_key_package_queries_use_limit_12(&fetcher);
    assert_eq!(
        listing
            .iter()
            .filter(|record| record.relay)
            .map(|record| record.key_package_event_id.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([newer.id.as_str(), other.id.as_str()])
    );
    assert_eq!(
        history
            .iter()
            .map(|event| event.key_package_event_id.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([older.id.as_str(), newer.id.as_str(), other.id.as_str()])
    );
    assert_eq!(
        history
            .iter()
            .filter(|event| event.is_current)
            .map(|event| event.key_package_event_id.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([newer.id.as_str(), other.id.as_str()])
    );
    assert!(relay.published_events.lock().unwrap().is_empty());

    seed_fetcher(
        &fetcher,
        &account,
        vec![other.clone(), newer.clone(), older.clone()],
        &[DIRECTORY],
    );
    fetcher.requests.lock().unwrap().clear();
    let reversed = app
        .account_key_package_records(&account.label, vec![endpoint(DIRECTORY)], Vec::new())
        .await
        .unwrap();
    assert_eq!(
        reversed
            .iter()
            .filter(|record| record.relay)
            .map(|record| record.key_package_event_id.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([newer.id.as_str(), other.id.as_str()])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_history_unions_duplicate_event_ids_across_endpoints() {
    let (_dir, app, account, fetcher, _relay) = inventory_fixture();
    let [older, newer, _other] = same_slot_events(&app, &account).await;
    const SECOND: &str = "wss://shared.example";
    let mut by_endpoint = HashMap::new();
    by_endpoint.insert(DIRECTORY.into(), vec![older.clone(), newer.clone()]);
    by_endpoint.insert(SECOND.into(), vec![newer.clone(), older.clone()]);
    seed_fetcher_by_endpoint(&fetcher, &account, by_endpoint, &[DIRECTORY, SECOND]);

    let duplicated = app
        .account_key_package_relay_events(
            &account.label,
            vec![endpoint(DIRECTORY), endpoint(SECOND)],
        )
        .await
        .unwrap();
    let current = duplicated
        .iter()
        .find(|event| event.key_package_event_id == newer.id)
        .expect("current event");
    assert!(current.is_current);
    assert_eq!(
        current.source_relays,
        vec![DIRECTORY.to_owned(), SECOND.to_owned()]
    );
    assert_eq!(
        duplicated
            .iter()
            .filter(|event| event.key_package_event_id == older.id
                || event.key_package_event_id == newer.id)
            .count(),
        2
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn superseded_key_package_event_remains_deletable() {
    let (_dir, app, account, fetcher, relay) = inventory_fixture();
    let [older, newer, _other] = same_slot_events(&app, &account).await;
    seed_fetcher(
        &fetcher,
        &account,
        vec![older.clone(), newer.clone()],
        &[DIRECTORY],
    );
    write_key_package_cache(
        &app,
        &account,
        SLOT,
        newer.tag_value("i").expect("current event has an i tag"),
        &newer.id,
    );

    let history = app
        .account_key_package_relay_events(&account.label, vec![endpoint(DIRECTORY)])
        .await
        .unwrap();
    let superseded = history
        .iter()
        .find(|event| event.key_package_event_id == older.id)
        .expect("older event remains in history");
    assert!(!superseded.is_current);
    assert!(relay.published_events.lock().unwrap().is_empty());

    let accepted = app
        .delete_key_package_event(
            &account.label,
            &superseded.key_package_event_id,
            superseded
                .source_relays
                .iter()
                .cloned()
                .map(TransportEndpoint)
                .collect(),
        )
        .await
        .unwrap();
    assert!(accepted >= 1);
    assert_eq!(kind5_targets(&relay), vec![older.id.clone()]);
    assert!(key_package_cache_exists(&app, &account.label));

    let listing = app
        .account_key_package_records(&account.label, vec![endpoint(DIRECTORY)], Vec::new())
        .await
        .unwrap();
    assert!(
        listing
            .iter()
            .any(|record| record.relay && record.key_package_event_id == newer.id)
    );
}

/// The kind 5 requests the relay saw, as tag lists.
fn kind5_tags(relay: &ScriptedPushRelayClient) -> Vec<(u64, Vec<Vec<String>>)> {
    relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|event| event.kind == 5)
        .map(|event| (event.created_at, event.tags.clone()))
        .collect()
}

fn slot_deletion_tags(account: &AccountSummary, slot_id: &str) -> Vec<Vec<String>> {
    vec![
        vec![
            "a".to_owned(),
            format!("30443:{}:{slot_id}", account.account_id_hex),
        ],
        vec!["k".to_owned(), "30443".to_owned()],
    ]
}

fn inventory_setup() -> AccountSetupRequest {
    AccountSetupRequest {
        default_relays: vec![endpoint(DIRECTORY)],
        bootstrap_relays: vec![endpoint(DIRECTORY)],
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    }
}

fn sign_out_fixture() -> impl Future<
    Output = (
        tempfile::TempDir,
        MarmotApp,
        MarmotAppRuntime,
        AccountSummary,
        Arc<MemberResolutionDirectoryFetcher>,
        Arc<ScriptedPushRelayClient>,
    ),
> {
    boxed(|| async {
        let directory = tempfile::tempdir().unwrap();
        let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
        let relay = Arc::new(ScriptedPushRelayClient::default());
        fetcher.serve_relay_lists_published_through(relay.clone());

        let app = inventory_app(
            MarmotApp::with_relay_and_config(
                directory.path(),
                DIRECTORY,
                // This device's one slot; the session owns withdrawing the
                // derived post-quantum slot with it.
                MarmotAppConfig::default()
                    .with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID]),
            ),
            &relay,
            &fetcher,
        );
        let runtime = MarmotAppRuntime::new(app.clone());
        boxed(|| runtime.start()).await.unwrap();
        let account = boxed(|| {
            runtime.create_identity(AccountSetupRequest {
                publish_initial_key_package: false,
                ..inventory_setup()
            })
        })
        .await
        .unwrap()
        .account;
        // Other devices' publications of this account, in their own slots.
        let events = same_slot_events(&app, &account).await;
        seed_fetcher(&fetcher, &account, events.into(), &[DIRECTORY]);
        (directory, app, runtime, account, fetcher, relay)
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sign_out_deletes_this_devices_slot_with_every_version_in_it() {
    let (_dir, _app, runtime, account, _fetcher, relay) = sign_out_fixture().await;
    // Two publications in this device's slot: a superseded one and the
    // current one.
    for _ in 0..2 {
        runtime
            .rotate_key_package(&account.account_id_hex)
            .await
            .unwrap();
    }
    let lifecycle = runtime
        .key_package_maintenance_status(&account.account_id_hex)
        .await
        .unwrap()
        .unwrap();
    let own_slot = lifecycle.stable_slot_id.clone();
    assert!(own_slot != SLOT && own_slot != OTHER_SLOT);
    assert!(!lifecycle.retained_private_material.is_empty());

    let outcome = runtime
        .sign_out(
            &account.account_id_hex,
            SignOutOptions {
                delete_key_packages: true,
            },
        )
        .await
        .unwrap();
    // One request names the slot and nothing else; relays drop every
    // version in it up to its time, the superseded one included.
    let deletions = kind5_tags(&relay);
    assert_eq!(deletions.len(), 1);
    let (deleted_at, tags) = &deletions[0];
    assert_eq!(tags, &slot_deletion_tags(&account, &own_slot));
    assert!(*deleted_at >= lifecycle.authored_event_created_at.unwrap().0);
    assert_eq!(outcome.key_packages_deleted, 1);
    assert!(outcome.key_package_failures.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wipe_deletes_no_key_package_this_device_did_not_publish() {
    let (_dir, _app, runtime, account, _fetcher, relay) = sign_out_fixture().await;
    runtime
        .rotate_key_package(&account.account_id_hex)
        .await
        .unwrap();
    let own_slot = primary_slot(&runtime, &account.account_id_hex).await;
    assert!(own_slot != SLOT && own_slot != OTHER_SLOT);

    let outcome = runtime
        .sign_out_and_wipe(&account.account_id_hex)
        .await
        .unwrap();
    let deletions = kind5_tags(&relay);
    assert_eq!(deletions.len(), 1);
    assert_eq!(deletions[0].1, slot_deletion_tags(&account, &own_slot));
    assert_eq!(outcome.key_packages_deleted, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listing_does_not_publish_and_deletion_uses_explicit_targets() {
    let (_dir, app, account, fetcher, relay) = inventory_fixture();
    let [older, newer, _other] = same_slot_events(&app, &account).await;
    seed_fetcher(
        &fetcher,
        &account,
        vec![older.clone(), newer.clone()],
        &[DIRECTORY],
    );
    relay.script([true, false]);
    let _ = app
        .account_key_package_records(&account.label, vec![endpoint(DIRECTORY)], Vec::new())
        .await
        .unwrap();
    assert!(relay.attempted_events().is_empty());
    assert!(relay.published_events.lock().unwrap().is_empty());

    let accepted = app
        .delete_key_package_event(&account.label, &older.id, vec![endpoint(DIRECTORY)])
        .await
        .unwrap();
    assert_eq!(accepted, 1);
    let error = app
        .delete_key_package_event(
            &account.label,
            &newer.id,
            vec![endpoint("wss://second.example")],
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            &error,
            crate::AppError::Transport(cgka_traits::TransportAdapterError::Publish(reason))
                if reason == "injected publish failure"
        ),
        "{error:?}"
    );
    let attempts = relay.attempted_events();
    assert_eq!(attempts.len(), 2);
    assert_eq!(attempts[0].tag_value("e"), Some(older.id.as_str()));
    assert_eq!(attempts[1].tag_value("e"), Some(newer.id.as_str()));
    assert_eq!(
        relay.attempted_routes(),
        [
            (5, vec![endpoint(DIRECTORY)]),
            (5, vec![endpoint("wss://second.example")]),
        ]
    );
    assert_eq!(kind5_targets(&relay), [older.id]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manual_deletion_reaches_every_relay_on_its_own() {
    let directory = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    // One relay's acknowledgement cancels the rest of a shared request.
    relay.accept_first_endpoint_only();
    relay.make_endpoints_unavailable(&["wss://down.example"]);
    let app =
        MarmotApp::with_relay(directory.path(), DIRECTORY).with_test_relay_client(relay.clone());
    let account = app.account_home().create_account("alice").unwrap();
    let relays = ["wss://a.example", "wss://down.example", "wss://b.example"].map(endpoint);

    let accepted = app
        .delete_key_package_event(&account.label, &"66".repeat(32), relays.to_vec())
        .await
        .unwrap();

    assert_eq!(
        relay.attempted_routes(),
        relays.map(|endpoint| (5, vec![endpoint]))
    );
    assert_eq!(accepted, 2);
    // The account's signer, which may be remote, is asked once.
    let sent = relay.attempted_events();
    assert!(sent[0].sig.is_some());
    assert!(sent.iter().all(|event| *event == sent[0]));
}

fn runtime_inventory_fixture() -> impl Future<
    Output = (
        tempfile::TempDir,
        MarmotAppRuntime,
        AccountSummary,
        Arc<MemberResolutionDirectoryFetcher>,
        Arc<ScriptedPushRelayClient>,
    ),
> {
    boxed(|| async {
        let directory = tempfile::tempdir().unwrap();
        let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
        let relay = Arc::new(ScriptedPushRelayClient::default());
        fetcher.serve_relay_lists_published_through(relay.clone());
        let app = inventory_app(
            MarmotApp::with_relay(directory.path(), DIRECTORY),
            &relay,
            &fetcher,
        );
        let runtime = MarmotAppRuntime::new(app);
        boxed(|| runtime.start()).await.unwrap();
        let created = boxed(|| runtime.create_identity(inventory_setup()))
            .await
            .unwrap();
        fetcher.requests.lock().unwrap().clear();
        (directory, runtime, created.account, fetcher, relay)
    })
}

fn published_key_package_events(relay: &ScriptedPushRelayClient) -> Vec<NostrTransportEvent> {
    relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|event| event.kind == KIND_MARMOT_KEY_PACKAGE)
        .cloned()
        .collect()
}

/// KeyPackage lookups the directory fetcher has served. The runtime's
/// directory sync reconciles the account's block list in the background, so a
/// local-only read is judged by the KeyPackage queries it would have needed,
/// not by every fetch that happens to land meanwhile.
fn key_package_fetches(fetcher: &MemberResolutionDirectoryFetcher) -> usize {
    fetcher
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|request| {
            request
                .queries
                .iter()
                .any(|query| query.kind == KIND_MARMOT_KEY_PACKAGE)
        })
        .count()
}

fn assert_local_only_invariants(entries: &[AccountKeyPackageInventoryEntry]) {
    assert!(
        entries.iter().all(|entry| {
            entry.record.local
                && !entry.record.relay
                && entry.local_state != AccountKeyPackageLocalState::NotLocal
                && entry.record.local == entry.local_state.is_local()
        }),
        "local inventory must stay local-only with typed durable states"
    );
}

/// The `0x0001` KeyPackages among `entries`, by the suite each one's
/// publication names. Each suite an account publishes in has its own current
/// KeyPackage and rotation (#3973); the coherence tests follow the primary.
fn primary_entries(
    relay: &ScriptedPushRelayClient,
    entries: Vec<AccountKeyPackageInventoryEntry>,
) -> Vec<AccountKeyPackageInventoryEntry> {
    let published = relay.published_events.lock().unwrap();
    let primary: BTreeSet<_> = published
        .iter()
        .filter(|event| {
            event.kind == KIND_MARMOT_KEY_PACKAGE
                && event.tag_value("mls_ciphersuite") == Some("0x0001")
        })
        .filter_map(|event| event.tag_value("i"))
        .collect();
    entries
        .into_iter()
        .filter(|entry| primary.contains(entry.record.key_package_ref_hex.as_str()))
        .collect()
}

fn local_primary_entries(
    runtime: &MarmotAppRuntime,
    relay: &ScriptedPushRelayClient,
    account_id: &str,
) -> Vec<AccountKeyPackageInventoryEntry> {
    primary_entries(
        relay,
        runtime.local_account_key_packages(account_id).unwrap(),
    )
}

fn slot_entry<'a>(
    entries: &'a [AccountKeyPackageInventoryEntry],
    slot: &str,
    state: AccountKeyPackageLocalState,
) -> &'a AccountKeyPackageInventoryEntry {
    entries
        .iter()
        .find(|entry| entry.local_state == state && entry.record.key_package_id == slot)
        .unwrap_or_else(|| panic!("expected {state:?} in slot {slot}"))
}

fn current_ref(entries: &[AccountKeyPackageInventoryEntry]) -> Option<&str> {
    entries
        .iter()
        .find(|entry| entry.local_state == AccountKeyPackageLocalState::Current)
        .map(|entry| entry.record.key_package_ref_hex.as_str())
}

fn is_mixed_retained_without_new_current(
    entries: &[AccountKeyPackageInventoryEntry],
    previous_current_ref: &str,
) -> bool {
    let retained_previous = entries.iter().any(|entry| {
        entry.local_state == AccountKeyPackageLocalState::RetainedPrivateMaterial
            && entry.record.key_package_ref_hex == previous_current_ref
    });
    retained_previous && current_ref(entries).is_none()
}

enum InventorySeamState {
    WaitingForHold,
    Holding { release_at: Instant },
    Released,
    RotatedBeforeRelease,
}

struct InventorySeamHandshake {
    hook: Arc<dyn Fn() + Send + Sync>,
    entered: Arc<tokio::sync::Notify>,
    released: Arc<tokio::sync::Notify>,
    state: Arc<(Mutex<InventorySeamState>, Condvar)>,
}

fn inventory_seam_handshake() -> InventorySeamHandshake {
    let entered = Arc::new(tokio::sync::Notify::new());
    let released = Arc::new(tokio::sync::Notify::new());
    let state = Arc::new((
        Mutex::new(InventorySeamState::WaitingForHold),
        Condvar::new(),
    ));
    let hook_entered = entered.clone();
    let hook_released = released.clone();
    let hook_state = state.clone();
    InventorySeamHandshake {
        hook: Arc::new(move || {
            hook_entered.notify_one();
            let (lock, cvar) = &*hook_state;
            let mut guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            loop {
                match *guard {
                    InventorySeamState::WaitingForHold => {
                        guard = cvar
                            .wait(guard)
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                    }
                    InventorySeamState::Holding { release_at } => {
                        let remaining = release_at.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            *guard = InventorySeamState::Released;
                            break;
                        }
                        let (next, _) = cvar
                            .wait_timeout(guard, remaining)
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        guard = next;
                    }
                    InventorySeamState::Released | InventorySeamState::RotatedBeforeRelease => {
                        break;
                    }
                }
            }
            drop(guard);
            hook_released.notify_one();
        }),
        entered,
        released,
        state,
    }
}

impl InventorySeamHandshake {
    fn start_hold(&self, duration: Duration) {
        let (lock, cvar) = &*self.state;
        let mut state = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if matches!(*state, InventorySeamState::WaitingForHold) {
            *state = InventorySeamState::Holding {
                release_at: Instant::now() + duration,
            };
            cvar.notify_all();
        }
    }

    fn release_read(&self) {
        let (lock, cvar) = &*self.state;
        let mut state = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if !matches!(*state, InventorySeamState::RotatedBeforeRelease) {
            *state = InventorySeamState::Released;
        }
        cvar.notify_all();
    }

    fn rotated_before_release(&self) -> bool {
        let (lock, _) = &*self.state;
        matches!(
            *lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner()),
            InventorySeamState::RotatedBeforeRelease
        )
    }
}

// Release the reader even if an assertion fails, so runtime teardown cannot
// strand a blocking snapshot hook.
impl Drop for InventorySeamHandshake {
    fn drop(&mut self) {
        self.release_read();
    }
}

fn assert_coherent_rotation_inventory(
    entries: &[AccountKeyPackageInventoryEntry],
    previous_current_ref: &str,
) {
    assert!(
        !is_mixed_retained_without_new_current(entries, previous_current_ref),
        "previously current package must not be retained while the new current owned package is missing"
    );
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry.local_state == AccountKeyPackageLocalState::Current)
            .count(),
        1,
        "coherent inventory must include exactly one Current package"
    );
    let current =
        current_ref(entries).expect("coherent inventory must include exactly one Current package");
    if current == previous_current_ref {
        assert!(
            entries.iter().all(|entry| {
                entry.local_state != AccountKeyPackageLocalState::RetainedPrivateMaterial
                    || entry.record.key_package_ref_hex != previous_current_ref
            }),
            "pre-rotation snapshot must still classify the previous package as Current"
        );
    } else {
        assert!(
            entries.iter().any(|entry| {
                entry.local_state == AccountKeyPackageLocalState::RetainedPrivateMaterial
                    && entry.record.key_package_ref_hex == previous_current_ref
            }),
            "post-rotation snapshot must retain the previous current package"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_inventory_reports_current_then_retained_after_rotation() {
    let (_dir, runtime, account, fetcher, relay) = runtime_inventory_fixture().await;
    let before = local_primary_entries(&runtime, &relay, &account.account_id_hex);
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].local_state, AccountKeyPackageLocalState::Current);
    assert_local_only_invariants(&before);
    let current_ref = before[0].record.key_package_ref_hex.clone();
    assert_eq!(key_package_fetches(&fetcher), 0);

    runtime
        .rotate_key_package(&account.account_id_hex)
        .await
        .unwrap();
    fetcher.requests.lock().unwrap().clear();
    let after = local_primary_entries(&runtime, &relay, &account.account_id_hex);
    assert_eq!(after.len(), 2);
    assert_local_only_invariants(&after);
    let current = after
        .iter()
        .find(|entry| entry.local_state == AccountKeyPackageLocalState::Current)
        .expect("rotated package is current");
    let retained = after
        .iter()
        .find(|entry| entry.local_state == AccountKeyPackageLocalState::RetainedPrivateMaterial)
        .expect("superseded package stays retained");
    assert_ne!(current.record.key_package_ref_hex, current_ref);
    assert_eq!(retained.record.key_package_ref_hex, current_ref);
    assert!(retained.record.key_package_event_id.is_empty());
    assert_eq!(key_package_fetches(&fetcher), 0);
    runtime.shutdown().await;
}

/// A host that reads a new account's local inventory before anything opens its
/// session creates the account's database with that read. The account stays a
/// new one: setup asks for no recovery and rotation publishes a KeyPackage in a
/// freshly minted slot, with device groups off or on (mdk#3486).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inventory_read_before_the_first_session_leaves_rotation_working() {
    for device_groups in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let home = AccountHome::open(directory.path());
        let account = home.create_account("alice").unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let app = MarmotApp::with_relays_and_account_home_and_config(
            directory.path(),
            vec![DIRECTORY.into()],
            home,
            MarmotAppConfig::white_noise().with_device_groups(device_groups),
        )
        .unwrap()
        .with_test_relay_client(relay.clone());
        let runtime = MarmotAppRuntime::new(app.clone());

        assert!(
            runtime
                .local_account_key_packages(&account.label)
                .unwrap()
                .is_empty()
        );
        assert!(app.account_storage_path(&account.label).exists());
        assert_eq!(
            runtime.account_setup_readiness(&account.label).unwrap(),
            AccountSetupReadiness::NetworkReady,
            "device groups {device_groups}"
        );

        let rotated = runtime
            .rotate_key_package(&account.label)
            .await
            .unwrap_or_else(|error| panic!("device groups {device_groups}: {error}"));
        let published = published_key_package_events(&relay);
        assert!(!published.is_empty(), "device groups {device_groups}");
        let slot = runtime
            .key_package_maintenance_status(&account.label)
            .await
            .unwrap()
            .unwrap()
            .stable_slot_id;
        assert_eq!(slot.len(), 64);
        assert!(
            published.iter().all(|event| event
                .tags
                .iter()
                .any(
                    |tag| tag.first().is_some_and(|name| name == "d") && tag.get(1) == Some(&slot)
                )),
            "KeyPackages go out in the minted slot (device groups {device_groups})"
        );
        assert!(rotated > 0);
        runtime.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_inventory_reports_signed_pending_replacement() {
    let directory = tempfile::tempdir().unwrap();
    let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
    let relay = Arc::new(ScriptedPushRelayClient::default());
    relay.block_next_publish();
    let app = inventory_app(
        MarmotApp::with_relay(directory.path(), DIRECTORY),
        &relay,
        &fetcher,
    );
    let runtime = MarmotAppRuntime::new(app);
    runtime.start().await.unwrap();
    let create_runtime = runtime.clone();
    let mut create = tokio::spawn(async move {
        create_runtime
            .create_identity_local_ready(inventory_setup())
            .await
    });
    relay.wait_for_blocked_publish().await;
    let created = tokio::time::timeout(Duration::from_secs(5), &mut create)
        .await
        .expect("local ready must not wait for publication")
        .unwrap()
        .unwrap();
    fetcher.requests.lock().unwrap().clear();
    let local = runtime
        .local_account_key_packages(&created.account.account_id_hex)
        .unwrap();
    assert_eq!(local.len(), 1);
    assert_eq!(
        local[0].local_state,
        AccountKeyPackageLocalState::PendingReplacement
    );
    assert!(local[0].record.local);
    assert!(!local[0].record.relay);
    assert!(!local[0].record.key_package_event_id.is_empty());
    assert_eq!(key_package_fetches(&fetcher), 0);
    relay.release_publish();
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cache_metadata_without_owned_bundle_is_not_local() {
    let (_dir, app, account, fetcher, _relay) = inventory_fixture();
    write_key_package_cache(&app, &account, SLOT, "cache-only-ref", "event-cache");
    let runtime = MarmotAppRuntime::new(app);
    let listing = runtime.local_account_key_packages(&account.label).unwrap();
    assert!(listing.is_empty());
    assert_eq!(key_package_fetches(&fetcher), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refresh_merges_current_echo_and_keeps_retained_local_only() {
    let (_dir, runtime, account, fetcher, relay) = runtime_inventory_fixture().await;
    runtime
        .rotate_key_package(&account.account_id_hex)
        .await
        .unwrap();
    let local = runtime
        .local_account_key_packages(&account.account_id_hex)
        .unwrap();
    // Rotation replaces the KeyPackage in each slot the device has one out
    // in (#3973); this test follows the primary slot's.
    let slot = primary_slot(&runtime, &account.account_id_hex).await;
    let current = slot_entry(&local, &slot, AccountKeyPackageLocalState::Current);
    let current_pkg = runtime
        .key_package_maintenance_status(&account.account_id_hex)
        .await
        .unwrap()
        .and_then(|lifecycle| lifecycle.current_key_package)
        .expect("owned current package");
    assert_eq!(
        key_package_metadata(&current_pkg)
            .unwrap()
            .key_package_ref_hex,
        current.record.key_package_ref_hex
    );
    let echo = published_key_package_events(&relay)
        .into_iter()
        .find(|event| event.id == current.record.key_package_event_id)
        .expect("rotated current event was published");
    seed_fetcher(&fetcher, &account, vec![echo.clone()], &[DIRECTORY]);

    let refreshed = runtime
        .refresh_account_key_packages(&account.account_id_hex, vec![endpoint(DIRECTORY)])
        .await
        .unwrap();
    let current_row = slot_entry(&refreshed, &slot, AccountKeyPackageLocalState::Current);
    assert!(current_row.record.local && current_row.record.relay);
    assert_eq!(current_row.record.key_package_event_id, echo.id);
    let retained = slot_entry(
        &refreshed,
        &slot,
        AccountKeyPackageLocalState::RetainedPrivateMaterial,
    );
    assert!(retained.record.local);
    assert!(!retained.record.relay);
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_refresh_does_not_mutate_or_delete_local_inventory() {
    let (_dir, runtime, account, fetcher, _relay) = runtime_inventory_fixture().await;
    let before = runtime
        .local_account_key_packages(&account.account_id_hex)
        .unwrap();
    fetcher.fail_all_fetches();
    let error = runtime
        .refresh_account_key_packages(&account.account_id_hex, vec![endpoint(DIRECTORY)])
        .await
        .expect_err("refresh must surface the fetch failure");
    assert!(
        matches!(error, crate::AppError::RelayDirectory(_)),
        "unexpected refresh error: {error:?}"
    );
    let after = runtime
        .local_account_key_packages(&account.account_id_hex)
        .unwrap();
    assert_eq!(before, after);
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_bootstrap_refresh_still_queries_the_network() {
    let (_dir, runtime, account, fetcher, _relay) = runtime_inventory_fixture().await;
    seed_fetcher(&fetcher, &account, Vec::new(), &[DIRECTORY]);
    fetcher.requests.lock().unwrap().clear();
    let _ = runtime
        .refresh_account_key_packages(&account.account_id_hex, Vec::new())
        .await;
    assert!(
        !fetcher.requests.lock().unwrap().is_empty(),
        "empty bootstrap must not turn refresh into an offline API"
    );
    runtime.shutdown().await;
}

/// The account's primary (`0x0001`) KeyPackage slot.
async fn primary_slot(runtime: &MarmotAppRuntime, account_id_hex: &str) -> String {
    runtime
        .key_package_maintenance_status(account_id_hex)
        .await
        .unwrap()
        .expect("a KeyPackage lifecycle")
        .stable_slot_id
}

fn hold_inventory_fetch(
    fetcher: &MemberResolutionDirectoryFetcher,
) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
    // Slot discovery also looks for KeyPackages, but asks for their
    // deletions in the same request. Only hold the inventory query.
    fetcher.hold_fetches_matching(|request| {
        matches!(request.queries.as_slice(), [query] if query.kind == KIND_MARMOT_KEY_PACKAGE)
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_refresh_uses_post_rotation_local_snapshot() {
    let (_dir, runtime, account, fetcher, relay) = runtime_inventory_fixture().await;
    let before = runtime
        .local_account_key_packages(&account.account_id_hex)
        .unwrap();
    // Rotation replaces the KeyPackage in each slot the device has one out
    // in (#3973); this test follows the primary slot's.
    let slot = primary_slot(&runtime, &account.account_id_hex).await;
    let original = before
        .iter()
        .find(|entry| entry.record.key_package_id == slot)
        .expect("the primary KeyPackage");
    let original_ref = original.record.key_package_ref_hex.clone();
    let original_event = published_key_package_events(&relay)
        .into_iter()
        .find(|event| event.id == original.record.key_package_event_id)
        .expect("initial current event was published");
    seed_fetcher(&fetcher, &account, vec![original_event], &[DIRECTORY]);
    runtime.catch_up_accounts().await.unwrap();
    let (entered, release) = hold_inventory_fetch(&fetcher);
    let account_id = account.account_id_hex.clone();
    let (refreshed, ()) = tokio::join!(
        runtime.refresh_account_key_packages(&account_id, vec![endpoint(DIRECTORY)]),
        async {
            tokio::time::timeout(Duration::from_secs(2), entered.notified())
                .await
                .expect("refresh must reach the held directory fetch");
            runtime.rotate_key_package(&account_id).await.unwrap();
            release.notify_one();
        }
    );
    let refreshed = refreshed.unwrap();
    let current = slot_entry(&refreshed, &slot, AccountKeyPackageLocalState::Current);
    assert_ne!(current.record.key_package_ref_hex, original_ref);
    let retained = slot_entry(
        &refreshed,
        &slot,
        AccountKeyPackageLocalState::RetainedPrivateMaterial,
    );
    assert_eq!(retained.record.key_package_ref_hex, original_ref);
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_inventory_uses_post_rotation_snapshot_and_matches_typed_records() {
    let (_dir, runtime, account, fetcher, relay) = runtime_inventory_fixture().await;
    let before = runtime
        .local_account_key_packages(&account.account_id_hex)
        .unwrap();
    let original_ref = before[0].record.key_package_ref_hex.clone();
    seed_fetcher(
        &fetcher,
        &account,
        published_key_package_events(&relay),
        &[DIRECTORY],
    );
    runtime.catch_up_accounts().await.unwrap();
    let (entered, release) = hold_inventory_fetch(&fetcher);
    let (legacy, ()) = tokio::join!(
        runtime.account_key_packages(&account.account_id_hex, vec![endpoint(DIRECTORY)]),
        async {
            tokio::time::timeout(Duration::from_secs(2), entered.notified())
                .await
                .expect("legacy inventory must reach the held fetch");
            runtime
                .rotate_key_package(&account.account_id_hex)
                .await
                .unwrap();
            release.notify_one();
        }
    );
    let legacy = legacy.unwrap();
    let local = runtime
        .local_account_key_packages(&account.account_id_hex)
        .unwrap();
    let current = current_ref(&local).unwrap();
    assert_ne!(current, original_ref);
    assert!(
        legacy
            .iter()
            .any(|record| record.key_package_ref_hex == current && record.local)
    );
    let typed = runtime
        .refresh_account_key_packages(&account.account_id_hex, vec![endpoint(DIRECTORY)])
        .await
        .unwrap();
    assert_eq!(
        legacy,
        typed
            .into_iter()
            .map(|entry| entry.record)
            .collect::<Vec<_>>()
    );
    runtime.shutdown().await;
}

async fn rotate_while_inventory_snapshot_is_held(
    runtime: &MarmotAppRuntime,
    account_id: &str,
    seam: &InventorySeamHandshake,
) {
    let started = Arc::new(tokio::sync::Notify::new());
    let seam_state = seam.state.clone();
    let rotate = tokio::spawn({
        let runtime = runtime.clone();
        let account_id = account_id.to_owned();
        let started = started.clone();
        async move {
            started.notify_one();
            let result = runtime.rotate_key_package(&account_id).await;
            let (lock, cvar) = &*seam_state;
            let mut state = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if matches!(
                *state,
                InventorySeamState::WaitingForHold | InventorySeamState::Holding { .. }
            ) {
                *state = if result.is_ok() {
                    InventorySeamState::RotatedBeforeRelease
                } else {
                    InventorySeamState::Released
                };
                cvar.notify_all();
            }
            result
        }
    });
    started.notified().await;
    // Time the hold on the reader thread's OS condvar rather than a Tokio
    // timer: the account worker blocks synchronously in SQLite while the
    // snapshot is held, which can starve Tokio's timer driver under load.
    // Removing the real snapshot wrapper makes `rotate` finish early and fail
    // the assertion below.
    seam.start_hold(Duration::from_secs(2));
    seam.released.notified().await;
    assert!(
        !seam.rotated_before_release(),
        "rotation crossed the held inventory snapshot"
    );
    tokio::time::timeout(Duration::from_secs(5), rotate)
        .await
        .expect("rotation after the snapshot must finish")
        .unwrap()
        .unwrap();
}

async fn interleave_local_at_inventory_seam(
    runtime: &MarmotAppRuntime,
    account_id: &str,
) -> Vec<AccountKeyPackageInventoryEntry> {
    let seam = inventory_seam_handshake();
    runtime.set_inventory_snapshot_between_reads_for_test(Some(seam.hook.clone()));
    let local_account = account_id.to_owned();
    let local_runtime = runtime.clone();
    let local_read = tokio::task::spawn_blocking(move || {
        local_runtime.local_account_key_packages(&local_account)
    });
    tokio::time::timeout(Duration::from_secs(2), seam.entered.notified())
        .await
        .expect("local snapshot must reach the ownership/lifecycle seam");
    rotate_while_inventory_snapshot_is_held(runtime, account_id, &seam).await;
    let local = tokio::time::timeout(Duration::from_secs(5), local_read)
        .await
        .expect("local snapshot must finish")
        .unwrap()
        .unwrap();
    runtime.set_inventory_snapshot_between_reads_for_test(None);
    local
}

async fn interleave_refresh_at_inventory_seam(
    runtime: &MarmotAppRuntime,
    account_id: &str,
) -> Vec<AccountKeyPackageInventoryEntry> {
    let seam = inventory_seam_handshake();
    runtime.set_inventory_snapshot_between_reads_for_test(Some(seam.hook.clone()));
    let refresh_account = account_id.to_owned();
    let refresh_runtime = runtime.clone();
    let refresh = tokio::spawn(async move {
        refresh_runtime
            .refresh_account_key_packages(&refresh_account, vec![endpoint(DIRECTORY)])
            .await
    });
    tokio::time::timeout(Duration::from_secs(2), seam.entered.notified())
        .await
        .expect("refresh snapshot must reach the ownership/lifecycle seam");
    rotate_while_inventory_snapshot_is_held(runtime, account_id, &seam).await;
    let refreshed = tokio::time::timeout(Duration::from_secs(5), refresh)
        .await
        .expect("refresh snapshot must finish")
        .unwrap()
        .unwrap();
    runtime.set_inventory_snapshot_between_reads_for_test(None);
    refreshed
}

fn current_inventory_ref(
    runtime: &MarmotAppRuntime,
    relay: &ScriptedPushRelayClient,
    account_id: &str,
) -> String {
    current_ref(&local_primary_entries(runtime, relay, account_id))
        .expect("current after interleave")
        .to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inventory_stays_coherent_when_rotation_interleaves_ownership_and_lifecycle() {
    let (_dir, runtime, account, fetcher, relay) = runtime_inventory_fixture().await;
    let before = local_primary_entries(&runtime, &relay, &account.account_id_hex);
    let original_ref = before[0].record.key_package_ref_hex.clone();
    let owned_before = runtime
        .app_for_test()
        .capture_durably_owned_key_packages_for_test(&account.label)
        .unwrap();

    runtime
        .rotate_key_package(&account.account_id_hex)
        .await
        .unwrap();
    let lifecycle_after = runtime
        .app_for_test()
        .capture_key_package_lifecycle_for_test(&account.label)
        .unwrap();
    let mixed = primary_entries(
        &relay,
        runtime
            .app_for_test()
            .project_local_account_key_package_inventory_for_test(
                &account.label,
                owned_before,
                lifecycle_after,
            )
            .unwrap(),
    );
    assert!(
        is_mixed_retained_without_new_current(&mixed, &original_ref),
        "split ownership/lifecycle reads must be able to drop the new current package"
    );

    let local_after_split = local_primary_entries(&runtime, &relay, &account.account_id_hex);
    assert_coherent_rotation_inventory(&local_after_split, &original_ref);
    assert_ne!(
        current_ref(&local_after_split).expect("snapshot current"),
        original_ref.as_str()
    );

    let snapshot_previous = current_inventory_ref(&runtime, &relay, &account.account_id_hex);
    seed_fetcher(
        &fetcher,
        &account,
        published_key_package_events(&relay),
        &[DIRECTORY],
    );
    let local = primary_entries(
        &relay,
        interleave_local_at_inventory_seam(&runtime, &account.account_id_hex).await,
    );
    assert_coherent_rotation_inventory(&local, &snapshot_previous);
    let refresh_previous = current_inventory_ref(&runtime, &relay, &account.account_id_hex);
    seed_fetcher(
        &fetcher,
        &account,
        published_key_package_events(&relay),
        &[DIRECTORY],
    );
    let refreshed = primary_entries(
        &relay,
        interleave_refresh_at_inventory_seam(&runtime, &account.account_id_hex).await,
    );
    assert_coherent_rotation_inventory(&refreshed, &refresh_previous);

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_out_and_unknown_account_local_reads() {
    let (_dir, runtime, account, fetcher, relay) = runtime_inventory_fixture().await;
    runtime
        .sign_out(
            &account.account_id_hex,
            SignOutOptions {
                delete_key_packages: false,
            },
        )
        .await
        .unwrap();
    fetcher.requests.lock().unwrap().clear();
    let local = local_primary_entries(&runtime, &relay, &account.account_id_hex);
    assert_eq!(local.len(), 1);
    assert_eq!(local[0].local_state, AccountKeyPackageLocalState::Current);
    assert_eq!(key_package_fetches(&fetcher), 0);
    assert!(
        runtime
            .local_account_key_packages("missing-account")
            .is_err()
    );
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_read_rejects_terminal_close_without_reopening() {
    let (_dir, runtime, account, _fetcher, _relay) = runtime_inventory_fixture().await;
    runtime.shutdown_and_close().await.unwrap();
    let error = runtime
        .local_account_key_packages(&account.account_id_hex)
        .expect_err("closed storage must stay closed");
    assert!(
        matches!(error, crate::AppError::Storage(_)),
        "unexpected close error: {error:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slot_withdrawal_reaches_every_usable_relay_on_its_own() {
    use marmot_session::{KeyPackagePublisher, KeyPackageSlotWithdrawal};

    let directory = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    // One relay's acknowledgement cancels the rest of a shared request.
    relay.accept_first_endpoint_only();
    let app =
        MarmotApp::with_relay(directory.path(), DIRECTORY).with_test_relay_client(relay.clone());
    let account = app.account_home().create_account("alice").unwrap();
    let publisher = crate::AppKeyPackagePublisher {
        app: app.clone(),
        account_label: account.label.clone(),
        signer: app.account_signer_for_summary(&account).unwrap(),
    };
    let usable = ["wss://a.example", "wss://b.example", "wss://c.example"];
    let unusable = endpoint("not a relay");
    let withdrawal = KeyPackageSlotWithdrawal {
        account_id: MemberId::new(hex::decode(&account.account_id_hex).unwrap()),
        slot_id: SLOT.to_owned(),
        created_at: cgka_traits::Timestamp(1_700_000_000),
        endpoints: vec![
            endpoint(usable[0]),
            unusable.clone(),
            endpoint(usable[1]),
            endpoint(usable[2]),
            endpoint(usable[0]),
        ],
    };

    let receipt = publisher
        .withdraw_key_package_slot(&withdrawal)
        .await
        .unwrap();

    assert_eq!(
        receipt.accepted,
        usable.iter().map(|url| endpoint(url)).collect::<Vec<_>>()
    );
    assert_eq!(receipt.failed, vec![unusable]);
    // Each usable relay got its own request for the same deletion.
    assert_eq!(
        relay.attempted_routes(),
        usable
            .iter()
            .map(|url| (5, vec![endpoint(url)]))
            .collect::<Vec<_>>()
    );
    let deletions = kind5_tags(&relay);
    assert_eq!(deletions.len(), 3);
    assert!(
        deletions
            .iter()
            .all(|(_, tags)| *tags == slot_deletion_tags(&account, SLOT))
    );
    // The account's signer, which may be remote, is asked once.
    let sent = relay.attempted_events();
    assert!(sent[0].sig.is_some());
    assert!(sent.iter().all(|event| *event == sent[0]));

    // Without the account's signature, no relay is asked.
    let unsigned = crate::AppKeyPackagePublisher {
        signer: crate::AccountSigner::Local(nostr::prelude::Keys::generate()),
        ..publisher
    };
    let receipt = unsigned
        .withdraw_key_package_slot(&withdrawal)
        .await
        .unwrap();
    assert!(receipt.accepted.is_empty());
    assert_eq!(receipt.failed.len(), 4);
    assert_eq!(relay.attempted_events().len(), sent.len());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_key_package_inventory_tracks_primary_and_secondary_ciphersuite_lifecycles() {
    use cgka_traits::DEFAULT_CIPHERSUITE_ID;
    use cgka_traits::MaintenanceStorage as _;
    use cgka_traits::app_components::{DeviceSlotId, derive_suite_slot};

    const PQ_ID: u16 = 0x0020;

    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let account = home.create_account("alice").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        DIRECTORY,
        MarmotAppConfig::white_noise().with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID, PQ_ID]),
    )
    .with_test_relay_client(relay);
    super::remember_test_member_inbox(&app, &account.account_id_hex, DIRECTORY);

    let mut client = app.client(&account.label).await.unwrap();
    client.run_due_maintenance().await.unwrap();
    drop(client);

    let storage = app.account_storage(&account.label).unwrap();
    let primary_lifecycle = storage
        .key_package_lifecycle(DEFAULT_CIPHERSUITE_ID)
        .unwrap()
        .unwrap();
    let secondary_lifecycle = storage.key_package_lifecycle(PQ_ID).unwrap().unwrap();
    let primary_slot: DeviceSlotId = hex::decode(&primary_lifecycle.stable_slot_id)
        .unwrap()
        .try_into()
        .unwrap();
    let expected_secondary_slot = hex::encode(derive_suite_slot(&primary_slot, PQ_ID));
    assert_eq!(secondary_lifecycle.stable_slot_id, expected_secondary_slot);

    let owned = app
        .capture_durably_owned_key_packages_for_test(&account.label)
        .unwrap();
    assert_eq!(owned.len(), 2);
    let records = app
        .local_key_package_records(&account.label, owned)
        .unwrap();
    assert_eq!(records.len(), 2);

    let snapshot = app
        .local_account_key_package_inventory_snapshot(&account.label)
        .unwrap();
    assert_eq!(snapshot.len(), 2);
    for lifecycle in [primary_lifecycle, secondary_lifecycle] {
        let entry = snapshot
            .iter()
            .find(|entry| entry.record.key_package_id == lifecycle.stable_slot_id)
            .unwrap();
        assert_eq!(entry.local_state, AccountKeyPackageLocalState::Current);
        assert_eq!(
            entry.record.key_package_event_id,
            hex::encode(lifecycle.authored_event_id.unwrap().as_slice())
        );
    }
}
