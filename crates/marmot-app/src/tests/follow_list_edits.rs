//! Follow and unfollow edit the current kind-3 event in place and never
//! republish a list MDK could only read part of (mdk#2268).

use std::sync::Arc;
use std::time::Duration;

use cgka_traits::TransportEndpoint;
use marmot_account::{AccountHome, AccountSummary};
use nostr::prelude::Keys;
use tokio::sync::Notify;
use transport_nostr::DirectoryRelayEventRecord;
use transport_nostr_peeler::NostrTransportEvent;

use super::relay_health_checks::PausedEventSigner;
use crate::{
    AccountRelayListBootstrap, AppError, KIND_NOSTR_CONTACT_LIST, MarmotApp, MarmotAppRuntime,
};
use nostr_directory::{CurrentFollowList, MAX_FOLLOW_LIST_ENTRIES};

struct Fixture {
    _relay: nostr_sdk::local_relay::LocalRelay,
    _directory: tempfile::TempDir,
    app: MarmotApp,
    runtime: MarmotAppRuntime,
    label: String,
    account_id_hex: String,
    endpoint: TransportEndpoint,
}

impl Fixture {
    async fn new() -> Self {
        Self::with_account(|home| home.create_account("alice").unwrap()).await
    }

    async fn with_account(create: impl FnOnce(AccountHome) -> AccountSummary) -> Self {
        let relay = crate::tests::limited_relay::app_relay().await;
        let url = relay.url().await.to_string();
        let directory = tempfile::tempdir().unwrap();
        let alice = create(AccountHome::open(directory.path()));
        let app = MarmotApp::with_relay(directory.path(), url.clone());
        let runtime = app.runtime();
        Self {
            _relay: relay,
            _directory: directory,
            app,
            runtime,
            label: alice.label,
            account_id_hex: alice.account_id_hex,
            endpoint: TransportEndpoint(url),
        }
    }

    fn bootstrap(&self) -> AccountRelayListBootstrap {
        AccountRelayListBootstrap::new(vec![self.endpoint.clone()], vec![self.endpoint.clone()])
    }

    /// Publish a kind-3 event with exactly these tags and content, then step
    /// past its second so a later edit is the newer replaceable event.
    async fn seed(&self, tags: Vec<Vec<String>>, content: &str) {
        let follows = nostr_directory::follows_from_tags(&tags);
        self.app
            .publish_account_follow_list_event(
                &self.label,
                None,
                tags,
                content.to_owned(),
                follows,
                self.bootstrap(),
            )
            .await
            .expect("seed follow list");
        tokio::time::sleep(Duration::from_millis(1_050)).await;
    }

    /// Let this device see a list that another one wrote, without the relay
    /// having it.
    async fn see_from_another_device(
        &self,
        keys: &Keys,
        tags: Vec<Vec<String>>,
        created_at: u64,
    ) -> NostrTransportEvent {
        let event = transport_nostr_adapter::sign_transport_event_for_publish(
            Arc::new(keys.clone()),
            &NostrTransportEvent::new_unsigned_at(
                self.account_id_hex.clone(),
                KIND_NOSTR_CONTACT_LIST,
                tags,
                String::new(),
                created_at,
            ),
        )
        .await
        .unwrap();
        self.app
            .directory()
            .ingest_directory_relay_event(DirectoryRelayEventRecord {
                endpoints: vec![self.endpoint.clone()],
                event: event.clone(),
            })
            .unwrap();
        event
    }

    async fn published(&self) -> (Vec<Vec<String>>, String) {
        let current = self.current().await;
        (current.tags, current.content)
    }

    async fn current(&self) -> CurrentFollowList {
        self.app
            .directory()
            .fetch_current_follow_list_event_for_account_id(
                &self.account_id_hex,
                vec![self.endpoint.clone()],
            )
            .await
            .expect("fetch follow list")
            .expect("a current follow list")
    }

    fn signing_keys(&self) -> Keys {
        self.app
            .account_home()
            .load_signing_keys(&self.label)
            .unwrap()
    }
}

fn account_id() -> String {
    nostr::prelude::Keys::generate().public_key().to_hex()
}

fn tag(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

fn p_tags(count: usize) -> Vec<Vec<String>> {
    (0..count).map(|_| tag(&["p", &account_id()])).collect()
}

fn sorted(mut ids: Vec<String>) -> Vec<String> {
    ids.sort();
    ids
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn follow_and_unfollow_keep_every_other_tag_and_the_content() {
    let fixture = Fixture::new().await;
    let (bob, carol, dave) = (account_id(), account_id(), account_id());
    let content = r#"{"wss://relay.example":{"read":true,"write":true}}"#;
    let seeded = vec![
        tag(&["p", &bob, "wss://bob.example", "bob"]),
        tag(&["t", "nostr"]),
        tag(&["p", &carol, "", "carol"]),
        tag(&["custom", "value"]),
    ];
    fixture.seed(seeded.clone(), content).await;

    let follows = fixture
        .runtime
        .follow_user(&fixture.label, &dave)
        .await
        .expect("follow dave");
    assert_eq!(
        follows,
        sorted(vec![bob.clone(), carol.clone(), dave.clone()])
    );
    let mut expected = seeded;
    expected.push(tag(&["p", &dave]));
    assert_eq!(fixture.published().await, (expected, content.to_owned()));
    tokio::time::sleep(Duration::from_millis(1_050)).await;

    let follows = fixture
        .runtime
        .unfollow_user(&fixture.label, &carol)
        .await
        .expect("unfollow carol");
    assert_eq!(follows, sorted(vec![bob.clone(), dave.clone()]));
    assert_eq!(
        fixture.published().await,
        (
            vec![
                tag(&["p", &bob, "wss://bob.example", "bob"]),
                tag(&["t", "nostr"]),
                tag(&["custom", "value"]),
                tag(&["p", &dave]),
            ],
            content.to_owned()
        )
    );
    assert_eq!(
        fixture.runtime.account_follows(&fixture.label).unwrap(),
        follows
    );
}

/// A relay that has not caught up answers with an older list than the one this
/// device has seen. An edit of that one would undo what changed since, and it
/// cannot tell that there is nothing to change either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_edit_never_starts_from_an_older_list_than_the_one_seen() {
    let fixture = Fixture::new().await;
    let keys = fixture.signing_keys();
    let (bob, carol, dave) = (account_id(), account_id(), account_id());
    let older = vec![tag(&["p", &bob])];
    fixture.seed(older.clone(), "").await;
    let carol_for_bob = vec![tag(&["p", &carol])];
    let newer = fixture
        .see_from_another_device(&keys, carol_for_bob, crate::unix_now_seconds())
        .await;

    // By the relay's list, the first two have nothing to change.
    for (user, following) in [(&bob, true), (&carol, false), (&dave, true), (&bob, false)] {
        let error = fixture
            .runtime
            .update_account_follow_list(
                &fixture.label,
                user,
                following,
                vec![fixture.endpoint.clone()],
                fixture.bootstrap(),
            )
            .await
            .expect_err("an edit must not start from an older list than the one seen");
        assert!(
            matches!(error, AppError::FollowListUnavailable),
            "{error:?}"
        );
    }
    assert_eq!(fixture.published().await, (older, String::new()));

    let account = fixture.app.account_home().account(&fixture.label).unwrap();
    fixture
        .app
        .publish_replaceable_event(
            &account,
            Arc::new(keys),
            std::slice::from_ref(&fixture.endpoint),
            &newer,
        )
        .await
        .expect("the relay catches up");
    let follows = fixture
        .runtime
        .follow_user(&fixture.label, &dave)
        .await
        .expect("follow dave");
    assert_eq!(follows, sorted(vec![carol, dave]));
}

/// Signing can wait for a person, and another device can change the list
/// meanwhile. The edit would undo that change. The next one is refused before
/// anybody is asked to sign it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_edit_is_not_published_over_a_list_that_arrived_while_it_was_signed() {
    let keys = Keys::generate();
    let account = keys.public_key().to_hex();
    let fixture =
        Fixture::with_account(|home| home.add_external_signer_account(&account).unwrap()).await;
    let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let signer = PausedEventSigner {
        keys: keys.clone(),
        entered: entered.clone(),
        release: release.clone(),
    };
    fixture
        .app
        .register_external_signer(&fixture.label, signer)
        .await
        .unwrap();
    let (bob, carol, dave) = (account_id(), account_id(), account_id());
    let seeded = vec![tag(&["p", &bob])];
    release.notify_one();
    fixture.seed(seeded.clone(), "").await;
    entered.notified().await;

    let (runtime, label, user) = (fixture.runtime.clone(), fixture.label.clone(), dave.clone());
    let mut follow = tokio::spawn(async move { runtime.follow_user(&label, &user).await });
    tokio::select! {
        () = entered.notified() => {}
        ended = &mut follow => panic!("the follow ended before it was signed: {ended:?}"),
    }
    let with_carol = vec![tag(&["p", &bob]), tag(&["p", &carol])];
    fixture
        .see_from_another_device(&keys, with_carol, crate::unix_now_seconds())
        .await;
    release.notify_one();

    let error = follow
        .await
        .unwrap()
        .expect_err("a follow must not undo a list that arrived while it was signed");
    assert!(
        matches!(error, AppError::FollowListUnavailable),
        "{error:?}"
    );

    let error = tokio::select! {
        () = entered.notified() => panic!("asked to sign an edit of an older list"),
        ended = fixture.runtime.follow_user(&fixture.label, &dave) => {
            ended.expect_err("a follow must not edit an older list than the one seen")
        }
    };
    assert!(
        matches!(error, AppError::FollowListUnavailable),
        "{error:?}"
    );
    assert_eq!(fixture.published().await, (seeded, String::new()));
}

/// The directory keeps the list of an account it has no entry for in its
/// search graph alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_is_dated_after_one_known_only_from_the_search_graph() {
    let fixture = Fixture::new().await;
    let ahead = crate::unix_now_seconds() + 60;
    fixture
        .see_from_another_device(&fixture.signing_keys(), p_tags(1), ahead)
        .await;
    assert_eq!(
        fixture
            .app
            .directory()
            .directory_entry_for_account_id(&fixture.account_id_hex)
            .unwrap(),
        None
    );

    fixture
        .app
        .publish_account_follow_list(&fixture.label, &[], fixture.bootstrap())
        .await
        .unwrap();
    assert_eq!(fixture.current().await.follow_list.created_at, ahead + 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_follow_list_at_the_cap_refuses_edits_without_publishing() {
    let fixture = Fixture::new().await;
    let mut seeded = p_tags(MAX_FOLLOW_LIST_ENTRIES - 1);
    seeded.push(tag(&["t", "nostr"]));
    fixture.seed(seeded.clone(), "").await;

    // One below the cap still takes a follow, which fills the list.
    let last = account_id();
    let follows = fixture
        .runtime
        .follow_user(&fixture.label, &last)
        .await
        .expect("a list below the cap takes a follow");
    assert_eq!(follows.len(), MAX_FOLLOW_LIST_ENTRIES);
    seeded.push(tag(&["p", &last]));
    assert_eq!(fixture.published().await, (seeded.clone(), String::new()));
    tokio::time::sleep(Duration::from_millis(1_050)).await;

    let error = fixture
        .runtime
        .follow_user(&fixture.label, &account_id())
        .await
        .expect_err("a follow must not publish a list MDK read only up to its cap");
    assert!(matches!(error, AppError::FollowListTooLarge), "{error:?}");
    let error = fixture
        .runtime
        .unfollow_user(&fixture.label, &last)
        .await
        .expect_err("an unfollow must not publish a list MDK read only up to its cap");
    assert!(matches!(error, AppError::FollowListTooLarge), "{error:?}");
    assert_eq!(
        fixture.published().await,
        (seeded, String::new()),
        "refused edits leave the published list untouched"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_follow_list_over_the_cap_refuses_edits_without_publishing() {
    let fixture = Fixture::new().await;
    let seeded = p_tags(MAX_FOLLOW_LIST_ENTRIES + 10);
    let listed_last = seeded.last().unwrap()[1].clone();
    fixture.seed(seeded.clone(), "").await;

    for following in [true, false] {
        let error = fixture
            .runtime
            .update_account_follow_list(
                &fixture.label,
                &listed_last,
                following,
                vec![fixture.endpoint.clone()],
                fixture.bootstrap(),
            )
            .await
            .expect_err("a list past the cap must not be republished");
        assert!(matches!(error, AppError::FollowListTooLarge), "{error:?}");
    }
    assert_eq!(fixture.published().await, (seeded, String::new()));
}
