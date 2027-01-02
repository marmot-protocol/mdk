use cgka_traits::TransportAdapterError;
use cgka_traits::transport_adapter::{
    TransportEndpoint, TransportEndpointFailure, TransportEndpointFailureKind,
    TransportEndpointRejectionCategory, TransportPublishFailure,
};

use tokio::sync::mpsc;

use super::account_worker::{AccountCatchUpOutcome, AccountStartupStage};
use super::subscriptions::{chat_list_mute_expiries, message_kind_filter_allows};
use super::*;
use crate::AppMessageProjection;
use crate::publish_endpoints_from_bootstrap;
use crate::tests::{ScriptedPushRelayClient, remember_test_member_inbox};

pub(super) fn relayless_alice(root: &std::path::Path) -> (MarmotApp, AccountSummary) {
    let app = MarmotApp::with_relays(root, vec![]);
    let account = app.account_home().create_account("alice").unwrap();
    (app, account)
}
pub(super) fn scripted_group<'a>(
    root: &'a std::path::Path,
    relay: &'a str,
    name: &'a str,
) -> impl std::future::Future<Output = (MarmotApp, AccountSummary, crate::AppClient, GroupId)> + 'a
{
    crate::client::boxed(|| async move {
        let account = AccountHome::open(root).create_account("alice").unwrap();
        let app = MarmotApp::with_relay(root, relay)
            .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
        let mut client = crate::client::boxed(|| app.client("alice")).await.unwrap();
        let group = crate::client::boxed(|| client.create_group(name, &[]))
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        (app, account, client, group)
    })
}
mod live_notifications {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn fixture() -> (tempfile::TempDir, MarmotApp, AccountSummary, GroupId) {
        let root = tempfile::tempdir().unwrap();
        let (app, account) = relayless_alice(root.path());
        let group = GroupId::new(vec![0xEE; 16]);
        let mut state = app.load_state("alice").unwrap();
        state.groups.push(AppGroupRecord::new(
            hex::encode(group.as_slice()),
            crate::groups::AppGroupNostrRoutingComponent::new(cgka_traits::NostrRoutingV1 {
                nostr_group_id: [0xDD; 32],
                relays: vec!["wss://relay.example".into()],
            })
            .unwrap(),
            "Before".into(),
            String::new(),
            crate::AppGroupImageInput::default(),
            crate::groups::AppGroupAdminPolicyComponent::new(Vec::new()),
            crate::groups::AppGroupMessageRetentionComponent::disabled(),
        ));
        app.save_state(&state).unwrap();
        (root, app, account, group)
    }

    fn message(account: &AccountSummary, group: &GroupId, id: u64) -> MarmotAppEvent {
        MarmotAppEvent::MessageReceived(RuntimeMessageReceived {
            account_id_hex: account.account_id_hex.clone(),
            account_label: account.label.clone(),
            message: ReceivedMessage {
                authority: None,
                message_id_hex: format!("{id:064x}"),
                source_message_id_hex: format!("{id:064x}"),
                sender: "bb".repeat(32),
                sender_display_name: Some("Sender".into()),
                group_id: group.clone(),
                source_epoch: 1,
                retention: None,
                plaintext: format!("Message {id}"),
                kind: cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
                tags: Vec::new(),
                recorded_at: 1,
                received_at: 1,
            },
        })
    }

    async fn next(subscription: &mut RuntimeNotificationsSubscription) -> NotificationUpdate {
        timeout(Duration::from_secs(5), subscription.recv())
            .await
            .expect("notification must arrive")
            .expect("subscription must remain open")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_burst_reuses_reads() {
        static SETTINGS: AtomicUsize = AtomicUsize::new(0);
        static GROUPS: AtomicUsize = AtomicUsize::new(0);
        fn trace(event: rusqlite::trace::TraceEvent<'_>) {
            if let rusqlite::trace::TraceEvent::Stmt(_, sql) = event {
                if sql.starts_with("SELECT") && sql.contains("FROM notification_settings") {
                    SETTINGS.fetch_add(1, Ordering::Relaxed);
                }
                if sql.starts_with("SELECT") && sql.contains("FROM account_groups") {
                    GROUPS.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        let (_root, app, account, group) = fixture();
        let runtime = app.runtime();
        let mut subscription = runtime.subscribe_notifications().unwrap();
        let storage = app.account_storage("alice").unwrap();
        storage
            .trace_queries_for_test(
                rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT,
                Some(trace),
            )
            .unwrap();
        for id in 1..=50 {
            runtime.events.send(message(&account, &group, id)).unwrap();
        }
        for id in 1..=50 {
            let update = next(&mut subscription).await;
            assert_eq!(update.message_id_hex, Some(format!("{id:064x}")));
            assert_eq!(update.preview_text, Some(format!("Message {id}")));
            assert_eq!(update.group_id_hex, hex::encode(group.as_slice()));
            assert_eq!(update.group_name.as_deref(), Some("Before"));
            assert_eq!(update.sender.display_name.as_deref(), Some("Sender"));
            assert_eq!(update.receiver.account_id_hex, account.account_id_hex);
            assert!(matches!(
                update.trigger,
                crate::NotificationTrigger::NewMessage
            ));
        }
        storage
            .trace_queries_for_test(rusqlite::trace::TraceEventCodes::empty(), None)
            .unwrap();
        assert_eq!(
            SETTINGS.load(Ordering::Relaxed),
            1,
            "one account settings read"
        );
        assert_eq!(GROUPS.load(Ordering::Relaxed), 1, "one group outline read");
        runtime.shutdown().await;
    }

    /// An agent item's later versions share its notification key, so the OS
    /// replaces the earlier alert; each version is still delivered once,
    /// whichever of its events is seen and however often.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_agent_item_versions_are_each_delivered_under_the_items_key() {
        use cgka_traits::app_event::{
            MARMOT_APP_EVENT_KIND_AGENT_ITEM, MARMOT_APP_EVENT_KIND_EDIT,
        };
        let (_root, app, account, group) = fixture();
        let runtime = app.runtime();
        let mut subscription = runtime.subscribe_notifications().unwrap();
        let item_tags = |version: &str| {
            [
                ["v", version],
                ["state", "waiting"],
                ["title", "Question"],
                ["harness", "codex"],
                ["item_id", "q"],
                ["seq", "1"],
                ["fields", r#"{"type":"question"}"#],
            ]
            .map(|tag| tag.map(str::to_owned).to_vec())
            .to_vec()
        };
        let item = format!("{:064x}", 10);
        let receive = |id: u64, kind: u64, tags: Vec<Vec<String>>, text: &str| {
            app.account_storage("alice")
                .unwrap()
                .app_storage()
                .record_app_event(&storage_sqlite::StoredAppEvent {
                    group_id_hex: hex::encode(group.as_slice()),
                    message_id_hex: format!("{id:064x}"),
                    source_message_id_hex: Some(format!("{id:064x}")),
                    source_epoch: Some(1),
                    direction: "received".to_owned(),
                    sender: "bb".repeat(32),
                    plaintext: text.to_owned(),
                    kind,
                    tags: tags.clone(),
                    recorded_at: 1,
                    received_at: 1,
                    origin_commit_id: None,
                    moderation_grant: false,
                })
                .unwrap();
            let mut event = message(&account, &group, id);
            if let MarmotAppEvent::MessageReceived(event) = &mut event {
                event.message.kind = kind;
                event.message.tags = tags;
                event.message.plaintext = text.to_owned();
            }
            event
        };
        let first = receive(
            10,
            MARMOT_APP_EVENT_KIND_AGENT_ITEM,
            item_tags("1"),
            "Allow `ls`?",
        );
        runtime.events.send(first).unwrap();
        let alerted = next(&mut subscription).await;
        assert_eq!(alerted.preview_text.as_deref(), Some("Allow `ls`?"));

        let mut edit_tags = vec![vec!["e".to_owned(), item.clone()]];
        edit_tags.extend(item_tags("2"));
        let edit = receive(
            11,
            MARMOT_APP_EVENT_KIND_EDIT,
            edit_tags,
            "Allow `git status`?",
        );
        runtime.events.send(edit.clone()).unwrap();
        let replaced = next(&mut subscription).await;
        assert_eq!(replaced.notification_key, alerted.notification_key);
        assert_eq!(replaced.message_id_hex, Some(item));
        assert_eq!(
            replaced.preview_text.as_deref(),
            Some("Allow `git status`?")
        );

        // The same version delivered again is not a new alert.
        runtime.events.send(edit).unwrap();
        // An item and its next version both stored before either is seen:
        // both events announce that version, once.
        let batched = format!("{:064x}", 20);
        let first = receive(
            20,
            MARMOT_APP_EVENT_KIND_AGENT_ITEM,
            item_tags("1"),
            "Allow `rm`?",
        );
        let mut edit_tags = vec![vec!["e".to_owned(), batched.clone()]];
        edit_tags.extend(item_tags("2"));
        let edit = receive(21, MARMOT_APP_EVENT_KIND_EDIT, edit_tags, "Allow `rm -r`?");
        runtime.events.send(first).unwrap();
        runtime.events.send(edit).unwrap();
        let once = next(&mut subscription).await;
        assert_eq!(once.message_id_hex, Some(batched));
        assert_eq!(once.preview_text.as_deref(), Some("Allow `rm -r`?"));
        runtime.events.send(message(&account, &group, 12)).unwrap();
        assert_eq!(
            next(&mut subscription).await.preview_text.as_deref(),
            Some("Message 12")
        );
        runtime.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_settings_and_mutes() {
        let (_root, app, account, group) = fixture();
        let barrier = app.account_home().create_account("barrier").unwrap();
        let mut barrier_state = app.load_state("barrier").unwrap();
        barrier_state.groups = app.groups("alice").unwrap().into();
        app.save_state(&barrier_state).unwrap();
        let group_hex = hex::encode(group.as_slice());
        let runtime = app.runtime();
        let mut subscription = runtime.subscribe_notifications().unwrap();

        runtime.events.send(message(&account, &group, 1)).unwrap();
        assert_eq!(
            next(&mut subscription).await.preview_text.as_deref(),
            Some("Message 1")
        );

        app.set_local_notifications_enabled("alice", false).unwrap();
        runtime.events.send(message(&account, &group, 2)).unwrap();
        runtime.events.send(message(&barrier, &group, 3)).unwrap();
        let update = next(&mut subscription).await;
        assert_eq!(update.account_id_hex, barrier.account_id_hex);
        assert_eq!(update.preview_text.as_deref(), Some("Message 3"));

        app.set_local_notifications_enabled("alice", true).unwrap();
        runtime.events.send(message(&account, &group, 4)).unwrap();
        let update = next(&mut subscription).await;
        assert_eq!(update.account_id_hex, account.account_id_hex);
        assert_eq!(update.preview_text.as_deref(), Some("Message 4"));

        app.set_chat_muted("alice", &group_hex, None).unwrap();
        let mut wake = WakeNotificationListener::new(&runtime.events, app.wall_now_seconds());
        runtime.events.send(message(&account, &group, 5)).unwrap();
        let mut mention = message(&account, &group, 6);
        if let MarmotAppEvent::MessageReceived(event) = &mut mention {
            event.message.tags = vec![vec!["p".into(), account.account_id_hex.clone()]];
        }
        runtime.events.send(mention).unwrap();
        runtime.events.send(message(&barrier, &group, 7)).unwrap();
        let update = next(&mut subscription).await;
        assert_eq!(update.account_id_hex, barrier.account_id_hex);
        assert_eq!(update.preview_text.as_deref(), Some("Message 7"));
        let wake_updates = wake.collect(&app, Duration::ZERO).await;
        assert_eq!(wake_updates.len(), 1);
        assert_eq!(wake_updates[0].notification_key, update.notification_key);

        app.clear_chat_muted("alice", &group_hex).unwrap();
        runtime.events.send(message(&account, &group, 8)).unwrap();
        let update = next(&mut subscription).await;
        assert_eq!(update.preview_text.as_deref(), Some("Message 8"));
        assert!(!update.is_mention);
        runtime.shutdown().await;
    }

    /// mdk#4318: the live notification stream follows the chat's mode with no
    /// stale cached value. Clearing a mute preserves the configured mode.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_notification_mode_filters_and_follows_toggles() {
        use crate::ChatNotificationMode::{All, DirectMentionsOnly};
        let (_root, app, account, group) = fixture();
        let group_hex = hex::encode(group.as_slice());
        // Open the directory caches before the timed wait. The first
        // notification otherwise opens them, which takes up to a second idle
        // and longer on a loaded machine.
        app.directory()
            .directory_entry_for_account_id(&account.account_id_hex)
            .unwrap();
        let runtime = app.runtime();
        let mut subscription = runtime.subscribe_notifications().unwrap();
        let mention = |id| {
            let mut event = message(&account, &group, id);
            if let MarmotAppEvent::MessageReceived(event) = &mut event {
                event.message.tags = vec![vec!["p".into(), account.account_id_hex.clone()]];
            }
            event
        };

        assert_eq!(
            runtime
                .chat_notification_settings("alice", &group_hex)
                .unwrap()
                .mode,
            All
        );
        // Under `All` a plain message notifies, which also warms the cache.
        runtime.events.send(message(&account, &group, 1)).unwrap();
        let update = next(&mut subscription).await;
        assert_eq!(update.preview_text.as_deref(), Some("Message 1"));
        assert!(!update.is_mention);

        let set = runtime
            .set_chat_notification_mode("alice", &group_hex, DirectMentionsOnly)
            .unwrap();
        assert_eq!((set.mode, set.muted), (DirectMentionsOnly, false));
        runtime.events.send(message(&account, &group, 2)).unwrap();
        runtime.events.send(mention(3)).unwrap();
        let update = next(&mut subscription).await;
        assert_eq!(update.preview_text.as_deref(), Some("Message 3"));
        assert!(update.is_mention);

        runtime
            .set_chat_notification_mode("alice", &group_hex, All)
            .unwrap();
        runtime.events.send(message(&account, &group, 4)).unwrap();
        assert_eq!(
            next(&mut subscription).await.preview_text.as_deref(),
            Some("Message 4")
        );

        let muted = runtime.set_chat_muted("alice", &group_hex, None).unwrap();
        assert_eq!((muted.mode, muted.muted), (All, true));

        let set = runtime
            .set_chat_notification_mode("alice", &group_hex, DirectMentionsOnly)
            .unwrap();
        assert_eq!((set.mode, set.muted), (DirectMentionsOnly, true));
        let unmuted = runtime.clear_chat_muted("alice", &group_hex).unwrap();
        assert_eq!((unmuted.mode, unmuted.muted), (DirectMentionsOnly, false));
        runtime.events.send(message(&account, &group, 5)).unwrap();
        runtime.events.send(mention(6)).unwrap();
        assert_eq!(
            next(&mut subscription).await.preview_text.as_deref(),
            Some("Message 6")
        );

        assert!(matches!(
            runtime.set_chat_notification_mode("alice", &"ab".repeat(16), All),
            Err(crate::AppError::UnknownGroup(_))
        ));
        runtime.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn chat_notification_settings_refuse_teardown_without_reopening_storage() {
        let (_root, app, account, group) = fixture();
        let runtime = app.runtime();
        let group_hex = hex::encode(group.as_slice());

        let transaction = runtime.accounts.worker_transactions.lock().await;
        let teardown = AccountTeardownGuard::new(&runtime.accounts, account.account_id_hex);
        app.drop_account_caches(&account.label);
        assert!(!app.account_storage_cached_for_test(&account.label));

        let label = &account.label;
        let assert_rejected = |result: Result<ChatNotificationSettings, AppError>| {
            assert!(
                matches!(&result, Err(AppError::AccountHome(AccountHomeError::UnknownAccount(rejected))) if rejected == label),
                "expected the chat settings call to reject teardown, got {result:?}"
            );
            assert!(!app.account_storage_cached_for_test(label));
        };
        assert_rejected(runtime.chat_notification_settings(label, &group_hex));
        assert_rejected(runtime.set_chat_muted(label, &group_hex, None));
        assert_rejected(runtime.clear_chat_muted(label, &group_hex));
        assert_rejected(runtime.set_chat_notification_mode(
            label,
            &group_hex,
            crate::ChatNotificationMode::DirectMentionsOnly,
        ));

        drop(teardown);
        drop(transaction);
        runtime.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_group_and_profiles() {
        let (_root, app, account, group) = fixture();
        let sender = "bb".repeat(32);
        app.directory()
            .remember_directory_profile(
                &sender,
                &UserProfileMetadata {
                    name: Some("Before Sender".into()),
                    created_at: 1,
                    ..Default::default()
                },
            )
            .unwrap();
        let runtime = app.runtime();
        let mut subscription = runtime.subscribe_notifications().unwrap();
        runtime.events.send(message(&account, &group, 1)).unwrap();
        let update = next(&mut subscription).await;
        assert_eq!(update.group_name.as_deref(), Some("Before"));
        assert_eq!(update.sender.display_name.as_deref(), Some("Before Sender"));

        let mut state = app.load_state("alice").unwrap();
        state.groups[0].profile = crate::groups::AppGroupProfileComponent::from_bytes(
            &cgka_traits::encode_component_vectors(&[b"After", b""]),
        );
        app.save_state(&state).unwrap();
        runtime.events.send(message(&account, &group, 2)).unwrap();
        let update = next(&mut subscription).await;
        assert_eq!(update.preview_text.as_deref(), Some("Message 2"));
        assert_eq!(update.group_name.as_deref(), Some("After"));
        assert_eq!(update.sender.display_name.as_deref(), Some("Before Sender"));

        app.directory()
            .remember_directory_profile(
                &sender,
                &UserProfileMetadata {
                    name: Some("After Sender".into()),
                    picture: Some("https://example.test/sender.png".into()),
                    created_at: 2,
                    ..Default::default()
                },
            )
            .unwrap();
        app.directory()
            .remember_directory_profile(
                &account.account_id_hex,
                &UserProfileMetadata {
                    name: Some("After Receiver".into()),
                    created_at: 2,
                    ..Default::default()
                },
            )
            .unwrap();
        runtime.events.send(message(&account, &group, 3)).unwrap();
        let update = next(&mut subscription).await;
        assert_eq!(update.preview_text.as_deref(), Some("Message 3"));
        assert_eq!(update.group_name.as_deref(), Some("After"));
        assert_eq!(update.sender.display_name.as_deref(), Some("After Sender"));
        assert_eq!(
            update.sender.picture_url.as_deref(),
            Some("https://example.test/sender.png")
        );
        assert_eq!(
            update.receiver.display_name.as_deref(),
            Some("After Receiver")
        );
        runtime.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_prefilter_skips_work() {
        static READS: AtomicUsize = AtomicUsize::new(0);
        fn trace(event: rusqlite::trace::TraceEvent<'_>) {
            if let rusqlite::trace::TraceEvent::Stmt(_, sql) = event
                && (sql.starts_with("SELECT") || sql.starts_with("WITH"))
            {
                READS.fetch_add(1, Ordering::Relaxed);
            }
        }

        let (_root, app, account, group) = fixture();
        let runtime = app.runtime();
        let mut subscription = runtime.subscribe_notifications().unwrap();
        let storage = app.account_storage("alice").unwrap();
        storage
            .trace_queries_for_test(
                rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT,
                Some(trace),
            )
            .unwrap();
        runtime.events.send(message(&account, &group, 1)).unwrap();
        assert_eq!(
            next(&mut subscription).await.preview_text.as_deref(),
            Some("Message 1")
        );
        let before = READS.load(Ordering::Relaxed);
        runtime.events.send(message(&account, &group, 2)).unwrap();
        assert_eq!(
            next(&mut subscription).await.preview_text.as_deref(),
            Some("Message 2")
        );
        let steady_reads = READS.load(Ordering::Relaxed) - before;
        assert!(
            steady_reads > 0,
            "eligible events must reach the real SQLite store"
        );
        let before = READS.load(Ordering::Relaxed);
        let dispatches = app.inner.notification_dispatches.load(Ordering::Relaxed);

        for (id, kind) in [
            (3, cgka_traits::MARMOT_APP_EVENT_KIND_DELETE),
            (4, cgka_traits::app_event::MARMOT_APP_EVENT_KIND_EDIT),
            (5, cgka_traits::MARMOT_APP_EVENT_KIND_AGENT_STREAM_START),
            (6, cgka_traits::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM),
            (7, u64::MAX),
        ] {
            let mut event = message(&account, &group, id);
            if let MarmotAppEvent::MessageReceived(event) = &mut event {
                event.message.kind = kind;
                event.message.tags = vec![vec!["e".into(), format!("{:064x}", 1)]];
            }
            runtime.events.send(event).unwrap();
        }
        runtime.events.send(message(&account, &group, 8)).unwrap();
        let update = next(&mut subscription).await;
        assert_eq!(update.message_id_hex, Some(format!("{:064x}", 8)));
        assert_eq!(update.preview_text.as_deref(), Some("Message 8"));
        assert_eq!(
            READS.load(Ordering::Relaxed) - before,
            steady_reads,
            "rejected kinds must add no SQLite reads before the FIFO sentinel"
        );
        assert_eq!(
            app.inner.notification_dispatches.load(Ordering::Relaxed) - dispatches,
            1,
            "only the eligible sentinel may dispatch blocking work"
        );
        storage
            .trace_queries_for_test(rusqlite::trace::TraceEventCodes::empty(), None)
            .unwrap();

        app.record_account_app_event(
            "alice",
            &AppMessageProjection {
                authority: None,
                message_id_hex: format!("{:064x}", 9),
                source_message_id_hex: None,
                direction: "sent".into(),
                group_id_hex: hex::encode(group.as_slice()),
                sender: account.account_id_hex.clone(),
                plaintext: "My message".into(),
                kind: cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
                tags: Vec::new(),
                source_epoch: Some(1),
                retention: None,
                recorded_at: Some(1),
                origin_commit_id: None,
                moderation_grant: false,
            },
        )
        .unwrap();
        let mut reaction = message(&account, &group, 10);
        if let MarmotAppEvent::MessageReceived(event) = &mut reaction {
            event.message.kind = cgka_traits::MARMOT_APP_EVENT_KIND_REACTION;
            event.message.plaintext = "+".into();
            event.message.tags = vec![vec!["e".into(), format!("{:064x}", 9)]];
        }
        runtime.events.send(reaction).unwrap();
        let update = next(&mut subscription).await;
        assert_eq!(update.message_id_hex, Some(format!("{:064x}", 10)));
        assert_eq!(update.reaction_emoji.as_deref(), Some("+"));
        assert_eq!(update.reacted_to_preview.as_deref(), Some("My message"));
        assert!(matches!(
            update.trigger,
            crate::NotificationTrigger::NewMessage
        ));
        runtime.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_missing_group_is_silent() {
        let (_root, app, account, group) = fixture();
        let runtime = app.runtime();
        let mut subscription = runtime.subscribe_notifications().unwrap();
        let missing = GroupId::new(vec![0xAA; 16]);
        runtime.events.send(message(&account, &missing, 1)).unwrap();
        runtime.events.send(message(&account, &group, 2)).unwrap();
        let update = next(&mut subscription).await;
        assert_eq!(update.message_id_hex, Some(format!("{:064x}", 2)));
        assert_eq!(update.group_name.as_deref(), Some("Before"));
        runtime.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_persisted_policy() {
        let (_root, app, account, group) = fixture();
        let barrier = app.account_home().create_account("barrier").unwrap();
        let mut state = app.load_state("barrier").unwrap();
        state.groups = app.groups("alice").unwrap().into();
        app.save_state(&state).unwrap();
        let runtime = app.runtime();
        let mut subscription = runtime.subscribe_notifications().unwrap();
        runtime.events.send(message(&account, &group, 1)).unwrap();
        assert_eq!(
            next(&mut subscription).await.group_name.as_deref(),
            Some("Before")
        );

        app.account_storage("alice")
            .unwrap()
            .app_storage()
            .set_local_notifications_enabled("alice", &account.account_id_hex, false)
            .unwrap();
        runtime.events.send(message(&account, &group, 2)).unwrap();
        runtime.events.send(message(&barrier, &group, 3)).unwrap();
        assert_eq!(
            next(&mut subscription).await.account_id_hex,
            barrier.account_id_hex
        );

        app.account_storage("alice")
            .unwrap()
            .app_storage()
            .set_local_notifications_enabled("alice", &account.account_id_hex, true)
            .unwrap();
        runtime.events.send(message(&account, &group, 4)).unwrap();
        let update = next(&mut subscription).await;
        assert_eq!(update.message_id_hex, Some(format!("{:064x}", 4)));
        assert_eq!(update.group_name.as_deref(), Some("Before"));
        runtime.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_deleted_group_is_silent() {
        let (_root, app, account, group) = fixture();
        let barrier = app.account_home().create_account("barrier").unwrap();
        let mut state = app.load_state("barrier").unwrap();
        state.groups = app.groups("alice").unwrap().into();
        app.save_state(&state).unwrap();
        let runtime = app.runtime();
        let mut subscription = runtime.subscribe_notifications().unwrap();
        runtime.events.send(message(&account, &group, 1)).unwrap();
        assert_eq!(
            next(&mut subscription).await.group_name.as_deref(),
            Some("Before")
        );

        assert!(
            app.delete_group_local_data("alice", &hex::encode(group.as_slice()))
                .unwrap()
        );
        // No GroupStateUpdated has reached this subscription.
        runtime.events.send(message(&account, &group, 2)).unwrap();
        runtime.events.send(message(&barrier, &group, 3)).unwrap();
        let update = next(&mut subscription).await;
        assert_eq!(update.account_id_hex, barrier.account_id_hex);
        assert_eq!(update.message_id_hex, Some(format!("{:064x}", 3)));
        runtime.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resolver_tracks_engine_forget() {
        let root = tempfile::tempdir().unwrap();
        let app = MarmotApp::with_relay(root.path(), "wss://relay.example")
            .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
        let account = app.account_home().create_account("alice").unwrap();
        let runtime = app.runtime();
        runtime.reconcile_accounts().await.unwrap();
        let group = runtime
            .create_group("alice", "Before", &[], None)
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let mut resolver = crate::notifications::NotificationResolver::default();
        let warm = crate::notifications::notification_update_from_event_cached(
            &app,
            &mut resolver,
            &message(&account, &group, 1),
        )
        .unwrap()
        .unwrap();
        assert_eq!(warm.group_name.as_deref(), Some("Before"));

        assert!(runtime.forget_group_local("alice", &group).await.unwrap());
        // The queued-message resolver has not consumed GroupStateUpdated.
        assert_eq!(
            crate::notifications::notification_update_from_event_cached(
                &app,
                &mut resolver,
                &message(&account, &group, 2),
            )
            .unwrap(),
            None
        );
        runtime.shutdown().await;
    }

    fn catch_up_fixture() -> (tempfile::TempDir, MarmotApp, AccountSummary, GroupId) {
        let root = tempfile::tempdir().unwrap();
        let app = MarmotApp::with_relay(root.path(), "wss://relay.example")
            .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
        let account = app.account_home().create_account("alice").unwrap();
        let group = GroupId::new(vec![0xEE; 16]);
        let mut state = app.load_state("alice").unwrap();
        state.groups.push(AppGroupRecord::new(
            hex::encode(group.as_slice()),
            crate::groups::AppGroupNostrRoutingComponent::new(cgka_traits::NostrRoutingV1 {
                nostr_group_id: [0xDD; 32],
                relays: vec!["wss://relay.example".into()],
            })
            .unwrap(),
            "Before".into(),
            String::new(),
            crate::AppGroupImageInput::default(),
            crate::groups::AppGroupAdminPolicyComponent::new(Vec::new()),
            crate::groups::AppGroupMessageRetentionComponent::disabled(),
        ));
        app.save_state(&state).unwrap();
        (root, app, account, group)
    }

    async fn next_event(
        subscription: &mut RuntimeNotificationsSubscription,
    ) -> crate::NotificationSubscriptionEvent {
        timeout(Duration::from_secs(5), subscription.recv_event())
            .await
            .expect("notification stream event must arrive")
            .expect("subscription must remain open")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn catch_up_emits_drain_marker_without_candidates_for_silent_events() {
        let (_root, app, account, group) = catch_up_fixture();
        let group_hex = hex::encode(group.as_slice());
        let sender = "bb".repeat(32);
        let runtime = app.runtime();
        let mut subscription = runtime.subscribe_notification_events().unwrap();

        // 1) Muted chat message produces no candidate, only DrainedThrough.
        app.set_chat_muted("alice", &group_hex, None).unwrap();
        runtime.events.send(message(&account, &group, 1)).unwrap();
        let id1 = runtime
            .catch_up_accounts_reporting()
            .await
            .unwrap()
            .catch_up_id;
        assert!(id1 >= 1);
        assert_eq!(
            next_event(&mut subscription).await,
            crate::NotificationSubscriptionEvent::DrainedThrough { catch_up_id: id1 }
        );
        app.clear_chat_muted("alice", &group_hex).unwrap();

        // 2) Blocked sender produces no candidate, only DrainedThrough.
        runtime.block_user("alice", &sender).await.unwrap();
        runtime.events.send(message(&account, &group, 2)).unwrap();
        let id2 = runtime
            .catch_up_accounts_reporting()
            .await
            .unwrap()
            .catch_up_id;
        assert!(id2 > id1);
        assert_eq!(
            next_event(&mut subscription).await,
            crate::NotificationSubscriptionEvent::DrainedThrough { catch_up_id: id2 }
        );
        runtime.unblock_user("alice", &sender).await.unwrap();

        // 3) Non-notifying commit/state update produces no candidate, only DrainedThrough.
        runtime
            .events
            .send(MarmotAppEvent::GroupStateUpdated {
                account_id_hex: account.account_id_hex.clone(),
                account_label: account.label.clone(),
                group_id: group.clone(),
            })
            .unwrap();
        let id3 = runtime
            .catch_up_accounts_reporting()
            .await
            .unwrap()
            .catch_up_id;
        assert!(id3 > id2);
        assert_eq!(
            next_event(&mut subscription).await,
            crate::NotificationSubscriptionEvent::DrainedThrough { catch_up_id: id3 }
        );

        // 4) Disabled-account notifications produce no candidate, only DrainedThrough.
        app.set_local_notifications_enabled("alice", false).unwrap();
        runtime.events.send(message(&account, &group, 3)).unwrap();
        let id4 = runtime
            .catch_up_accounts_reporting()
            .await
            .unwrap()
            .catch_up_id;
        assert!(id4 > id3);
        assert_eq!(
            next_event(&mut subscription).await,
            crate::NotificationSubscriptionEvent::DrainedThrough { catch_up_id: id4 }
        );

        runtime.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn catch_up_withholds_reused_drain_and_orders_fresh_candidate_before_marker() {
        let (_root, app, account, group) = catch_up_fixture();
        let runtime = app.runtime();
        let manager = runtime.accounts();
        let (commands, mut received) = crate::runtime::test_worker_channel(1);
        let (shutdown, mut stopped) = oneshot::channel();
        let events_for_worker = runtime.events.clone();
        let account_for_worker = account.clone();
        let group_for_worker = group.clone();
        let sequence = manager.catch_up_sequence_tracker();
        let reused_start = sequence.begin_pass();
        let _ = runtime.events.send(MarmotAppEvent::GroupJoined {
            account_id_hex: account.account_id_hex.clone(),
            account_label: account.label.clone(),
            group_id: GroupId::new(vec![0x42; 16]),
        });
        let worker_handle = tokio::spawn(async move {
            let mut reused_start = Some(reused_start);
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stopped => break,
                    cmd = received.recv() => match cmd {
                        Some(AccountWorkerCommand::Lifecycle(cmd))
                            if matches!(cmd.as_ref(), LifecycleCommand::CatchUp { .. }) =>
                        {
                            let LifecycleCommand::CatchUp { respond } = *cmd else {
                                unreachable!("checked above");
                            };
                            let start_seq = reused_start.take().unwrap_or_else(|| {
                                let start_seq = sequence.begin_pass();
                                let _ = events_for_worker.send(message(
                                    &account_for_worker,
                                    &group_for_worker,
                                    10,
                                ));
                                start_seq
                            });
                            let _ = respond.send(AccountCatchUpOutcome {
                                start_seq,
                                result: Ok(()),
                            });
                        }
                        Some(_) => {}
                        None => break,
                    },
                }
            }
        });
        manager.workers.lock().await.insert(
            account.account_id_hex.clone(),
            ManagedAccountWorker {
                ready: true,
                handle: worker_handle,
                commands,
                media_admission: Arc::new(Semaphore::new(MEDIA_COMMAND_QUEUE_LIMIT)),
                shutdown,
                unit: Default::default(),
                read_state: Default::default(),
                relay_checks: tokio::sync::watch::channel(Default::default()).1,
                tasks: Default::default(),
                media_audit: crate::media::audit::MediaAuditSink::disabled(),
            },
        );

        let mut subscription = runtime.subscribe_notification_events().unwrap();
        let reused_id = runtime
            .catch_up_accounts_reporting()
            .await
            .unwrap()
            .catch_up_id;
        assert_eq!(
            manager.catch_up_sequence_tracker().start_seq_for(reused_id),
            Some(reused_start)
        );
        let catch_up_id = runtime
            .catch_up_accounts_reporting()
            .await
            .unwrap()
            .catch_up_id;

        match next_event(&mut subscription).await {
            crate::NotificationSubscriptionEvent::Notification(update) => {
                assert_eq!(update.message_id_hex, Some(format!("{:064x}", 10)));
                assert_eq!(update.preview_text.as_deref(), Some("Message 10"));
            }
            other => panic!("expected candidate before drain marker, got {other:?}"),
        }
        assert_eq!(
            next_event(&mut subscription).await,
            crate::NotificationSubscriptionEvent::DrainedThrough { catch_up_id }
        );

        runtime.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn in_flight_pass_started_before_subscription_withholds_drain_marker() {
        let (_root, app, account, group) = catch_up_fixture();
        let runtime = app.runtime();

        // A pass starts and broadcasts a candidate before the subscriber attaches.
        let in_flight_start = runtime.accounts.begin_catch_up_pass_for_test();
        let _ = runtime.events.send(message(&account, &group, 90));

        let mut subscription = runtime.subscribe_notification_events().unwrap();
        // The pre-existing pass finishes after attachment; its marker must be
        // withheld because this subscriber missed its pre-attachment candidate.
        let in_flight_id = runtime
            .accounts
            .publish_catch_up_completed_for_test(in_flight_start);

        // A fresh pass started after attachment emits DrainedThrough normally.
        let clean_id = runtime
            .catch_up_accounts_reporting()
            .await
            .unwrap()
            .catch_up_id;
        assert!(clean_id > in_flight_id);
        assert_eq!(
            next_event(&mut subscription).await,
            crate::NotificationSubscriptionEvent::DrainedThrough {
                catch_up_id: clean_id,
            }
        );

        runtime.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wake_drain_keeps_buffered_candidates_through_quiet_passes() {
        let (_root, app, account, group) = catch_up_fixture();
        let runtime = app.runtime();
        let mut events = runtime.events.subscribe();
        let _ordered = runtime.events.notification_events.subscribe();
        let invite = MarmotAppEvent::GroupJoined {
            account_id_hex: account.account_id_hex.clone(),
            account_label: account.label.clone(),
            group_id: group.clone(),
        };
        runtime.events.send(invite).unwrap();
        for _ in 0..RUNTIME_EVENT_CAPACITY {
            runtime.accounts.publish_catch_up_completed();
        }
        runtime.events.send(message(&account, &group, 1)).unwrap();

        let mut drained = WakeNotificationDrain::default();
        drain_wake_notification_events(&mut events, &mut drained, Duration::ZERO).await;
        assert!(matches!(
            drained.events.as_slice(),
            [
                MarmotAppEvent::GroupJoined { .. },
                MarmotAppEvent::MessageReceived(_)
            ]
        ));
        assert!(!drained.lagged);
        assert!(events.is_empty());
        runtime.shutdown().await;
    }

    // The single-thread runtime parks the subscription task during the marker burst.
    #[tokio::test]
    async fn legacy_notification_reader_keeps_invite_after_quiet_passes() {
        let (_root, app, account, group) = catch_up_fixture();
        let runtime = app.runtime();
        let mut subscription = runtime.subscribe_notifications().unwrap();

        runtime.events.send(message(&account, &group, 41)).unwrap();
        next(&mut subscription).await;

        for _ in 0..=crate::APP_RUNTIME_SUBSCRIPTION_BUFFER {
            runtime.accounts.publish_catch_up_completed();
            tokio::task::yield_now().await;
        }
        assert!(runtime.events.is_empty());

        let invite = MarmotAppEvent::GroupJoined {
            account_id_hex: account.account_id_hex.clone(),
            account_label: account.label.clone(),
            group_id: GroupId::new(vec![0x42; 16]),
        };
        // An opted-in reader keeps the marker feed active. The legacy task
        // cannot poll during this burst on the current-thread runtime.
        let _ordered = runtime.subscribe_notification_events().unwrap();
        runtime.events.send(invite.clone()).unwrap();
        for _ in 0..RUNTIME_EVENT_CAPACITY {
            runtime.accounts.publish_catch_up_completed();
        }
        let update = next(&mut subscription).await;
        assert_eq!(update.trigger, crate::NotificationTrigger::GroupInvite);
        assert_eq!(update.group_id_hex, "42".repeat(16));

        runtime.events.send(invite).unwrap();
        runtime.events.send(message(&account, &group, 42)).unwrap();
        let update = next(&mut subscription).await;
        assert_eq!(update.message_id_hex, Some(format!("{:064x}", 42)));
        runtime.shutdown().await;
    }

    // Single-thread runtime keeps the notification task parked while flooding the broadcast ring.
    #[tokio::test]
    async fn lagged_subscription_recovers_candidates_but_withholds_lost_pass_marker() {
        let (_root, app, account, group) = catch_up_fixture();
        let runtime = app.runtime();

        // A catch-up completed before subscribing must not produce a spurious
        // drain marker on a later unrelated lag.
        let pre_sub_id = runtime
            .catch_up_accounts_reporting()
            .await
            .unwrap()
            .catch_up_id;
        assert!(pre_sub_id >= 1);

        let mut subscription = runtime.subscribe_notification_events().unwrap();
        // Record a fresh message in storage (matching normal worker commit-before-publish)
        // and publish its event and the pass marker, then flood the broadcast
        // channel past capacity without yielding. The current-thread runtime
        // keeps the notification task parked, so both the message and the
        // CatchUpCompleted marker are dropped by lag and only storage
        // recovery can surface the candidate.
        let now_secs = crate::unix_now_seconds();
        app.notification_settings("alice").unwrap();
        app.record_account_app_event_at(
            "alice",
            &crate::AppMessageProjection {
                authority: None,
                message_id_hex: format!("{:064x}", 77),
                source_message_id_hex: Some(format!("{:064x}", 77)),
                direction: "received".to_owned(),
                group_id_hex: hex::encode(group.as_slice()),
                sender: "bb".repeat(32),
                plaintext: "Recovered before marker".to_owned(),
                kind: cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
                tags: Vec::new(),
                source_epoch: Some(1),
                retention: None,
                recorded_at: Some(now_secs),
                origin_commit_id: None,
                moderation_grant: false,
            },
            now_secs,
        )
        .unwrap();
        // Precondition: storage alone rebuilds the candidate, so the
        // assertions below prove recovery rather than live delivery.
        assert_eq!(
            crate::notifications::recover_notification_updates(&app, Some(now_secs))
                .unwrap()
                .len(),
            1
        );
        let mut msg = message(&account, &group, 77);
        if let MarmotAppEvent::MessageReceived(event) = &mut msg {
            event.message.plaintext = "Recovered before marker".to_owned();
            event.message.recorded_at = now_secs;
            event.message.received_at = now_secs;
        }
        runtime.events.send(msg).unwrap();
        let catch_up_id = runtime.accounts.publish_catch_up_completed();
        assert!(catch_up_id > pre_sub_id);

        // Flood well past RUNTIME_EVENT_CAPACITY with non-notifying events so
        // the notification task hits RecvError::Lagged, then append one
        // retained message so awaiting it proves the full ring has drained
        // before the next pass publishes into it.
        for _ in 0..(RUNTIME_EVENT_CAPACITY + 64) {
            let _ = runtime.events.send(MarmotAppEvent::GroupStateUpdated {
                account_id_hex: account.account_id_hex.clone(),
                account_label: account.label.clone(),
                group_id: group.clone(),
            });
        }
        let mut tail_msg = message(&account, &group, 78);
        if let MarmotAppEvent::MessageReceived(event) = &mut tail_msg {
            event.message.plaintext = "Ring drained fence".to_owned();
            event.message.recorded_at = now_secs;
            event.message.received_at = now_secs;
        }
        runtime.events.send(tail_msg).unwrap();

        // Recovery cannot prove it covered everything the lag dropped, so the
        // lost pass is never certified; its candidate still arrives, followed
        // by the retained tail message, and the next complete pass is reported
        // normally.
        let first = timeout(Duration::from_secs(5), subscription.recv_event())
            .await
            .expect("storage recovery must emit the dropped candidate")
            .expect("subscription must remain open");
        match first {
            crate::NotificationSubscriptionEvent::Notification(update) => {
                assert_eq!(update.message_id_hex, Some(format!("{:064x}", 77)));
            }
            other => panic!("lag recovery must emit the candidate first, got {other:?}"),
        }
        match next_event(&mut subscription).await {
            crate::NotificationSubscriptionEvent::Notification(update) => {
                assert_eq!(update.message_id_hex, Some(format!("{:064x}", 78)));
            }
            other => panic!("expected retained tail message before next pass, got {other:?}"),
        }
        let next_id = runtime.accounts.publish_catch_up_completed();
        assert!(next_id > catch_up_id);
        match next_event(&mut subscription).await {
            crate::NotificationSubscriptionEvent::DrainedThrough { catch_up_id: id } => {
                assert_eq!(id, next_id, "the lost pass must not be certified");
            }
            other => panic!("expected the next pass marker, got {other:?}"),
        }
        runtime.shutdown().await;
    }

    // Single-thread runtime keeps the notification task parked while flooding the broadcast ring.
    #[tokio::test]
    async fn lagged_subscription_delivers_over_64_retained_messages_without_certifying() {
        let (_root, app, account, group) = catch_up_fixture();
        let runtime = app.runtime();
        let mut subscription = runtime.subscribe_notification_events().unwrap();

        // Single-threaded runtime keeps the spawned notification task parked
        // until we await below, so the broadcast ring deterministically drops
        // earlier non-notifying events while retaining all 70 messages + marker.
        for _ in 0..(RUNTIME_EVENT_CAPACITY + 16) {
            let _ = runtime.events.send(MarmotAppEvent::GroupStateUpdated {
                account_id_hex: account.account_id_hex.clone(),
                account_label: account.label.clone(),
                group_id: group.clone(),
            });
        }

        let now_secs = crate::unix_now_seconds();
        let total_messages: u64 = 70;
        let expected_ids: std::collections::HashSet<String> = (1..=total_messages)
            .map(|id| format!("{id:064x}"))
            .collect();
        for id in 1..=total_messages {
            let msg_id = format!("{id:064x}");
            app.account_storage("alice")
                .unwrap()
                .app_storage()
                .record_app_event(&storage_sqlite::StoredAppEvent {
                    group_id_hex: hex::encode(group.as_slice()),
                    message_id_hex: msg_id.clone(),
                    source_message_id_hex: Some(msg_id),
                    source_epoch: Some(1),
                    direction: "received".to_owned(),
                    sender: "bb".repeat(32),
                    plaintext: format!("retained message {id}"),
                    kind: cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
                    tags: Vec::new(),
                    recorded_at: now_secs + id,
                    received_at: now_secs + id,
                    origin_commit_id: None,
                    moderation_grant: false,
                })
                .unwrap();
            let mut msg = message(&account, &group, id);
            if let MarmotAppEvent::MessageReceived(event) = &mut msg {
                event.message.plaintext = format!("retained message {id}");
                event.message.recorded_at = now_secs + id;
                event.message.received_at = now_secs + id;
            }
            runtime.events.send(msg).unwrap();
        }
        let catch_up_id = runtime.accounts.publish_catch_up_completed();

        let mut seen_before_marker = std::collections::HashSet::new();
        while seen_before_marker != expected_ids {
            match next_event(&mut subscription).await {
                crate::NotificationSubscriptionEvent::Notification(update) => {
                    if let Some(id) = update.message_id_hex {
                        seen_before_marker.insert(id);
                    }
                }
                crate::NotificationSubscriptionEvent::DrainedThrough { catch_up_id: id } => {
                    panic!("the lagged pass {catch_up_id} must not be certified (got {id})");
                }
            }
        }
        // The lag is fully handled; the next complete pass is reported.
        let next_id = runtime.accounts.publish_catch_up_completed();
        assert!(next_id > catch_up_id);
        match next_event(&mut subscription).await {
            crate::NotificationSubscriptionEvent::DrainedThrough { catch_up_id: id } => {
                assert_eq!(id, next_id);
            }
            other => panic!("expected the next pass marker, got {other:?}"),
        }
        assert_eq!(
            seen_before_marker, expected_ids,
            "all 70 retained messages (exceeding SQLite's 64-row lag recovery limit) must still arrive"
        );
        runtime.shutdown().await;
    }

    // Single-thread runtime keeps the notification task parked while flooding the broadcast ring.
    #[tokio::test]
    async fn lagged_subscription_delivers_retained_group_joined_without_certifying() {
        let (_root, app, account, group) = catch_up_fixture();
        let runtime = app.runtime();
        let mut subscription = runtime.subscribe_notification_events().unwrap();

        for _ in 0..(RUNTIME_EVENT_CAPACITY + 16) {
            let _ = runtime.events.send(MarmotAppEvent::GroupStateUpdated {
                account_id_hex: account.account_id_hex.clone(),
                account_label: account.label.clone(),
                group_id: group.clone(),
            });
        }

        let invited_group = GroupId::new(vec![0x42; 32]);
        let invited_group_hex = hex::encode(invited_group.as_slice());
        runtime
            .events
            .send(MarmotAppEvent::GroupJoined {
                account_id_hex: account.account_id_hex.clone(),
                account_label: account.label.clone(),
                group_id: invited_group,
            })
            .unwrap();
        let catch_up_id = runtime.accounts.publish_catch_up_completed();

        loop {
            match next_event(&mut subscription).await {
                crate::NotificationSubscriptionEvent::Notification(update) => {
                    if update.group_id_hex == invited_group_hex
                        && update.trigger == crate::NotificationTrigger::GroupInvite
                    {
                        break;
                    }
                }
                crate::NotificationSubscriptionEvent::DrainedThrough { catch_up_id: id } => {
                    panic!("the lagged pass {catch_up_id} must not be certified (got {id})");
                }
            }
        }
        let next_id = runtime.accounts.publish_catch_up_completed();
        assert!(next_id > catch_up_id);
        match next_event(&mut subscription).await {
            crate::NotificationSubscriptionEvent::DrainedThrough { catch_up_id: id } => {
                assert_eq!(id, next_id);
            }
            other => panic!("expected the next pass marker, got {other:?}"),
        }
        runtime.shutdown().await;
    }

    // Single-thread runtime keeps the notification task parked while flooding the broadcast ring.
    #[tokio::test]
    async fn lagged_subscription_withholds_in_flight_pass_whose_candidate_was_dropped() {
        let (_root, app, account, group) = catch_up_fixture();
        let runtime = app.runtime();
        let mut subscription = runtime.subscribe_notification_events().unwrap();

        // Start a catch-up pass before the overflow, record a recoverable
        // message so we can fence deterministically on lag recovery, and
        // publish a GroupJoined that storage recovery cannot rebuild.
        let in_flight_start = runtime.accounts.begin_catch_up_pass_for_test();
        let now_secs = crate::unix_now_seconds();
        app.notification_settings("alice").unwrap();
        app.record_account_app_event_at(
            "alice",
            &crate::AppMessageProjection {
                authority: None,
                message_id_hex: format!("{:064x}", 88),
                source_message_id_hex: Some(format!("{:064x}", 88)),
                direction: "received".to_owned(),
                group_id_hex: hex::encode(group.as_slice()),
                sender: "bb".repeat(32),
                plaintext: "fence after lag".to_owned(),
                kind: cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
                tags: Vec::new(),
                source_epoch: Some(1),
                retention: None,
                recorded_at: Some(now_secs),
                origin_commit_id: None,
                moderation_grant: false,
            },
            now_secs,
        )
        .unwrap();
        let invited_group = GroupId::new(vec![0x43; 32]);
        runtime
            .events
            .send(MarmotAppEvent::GroupJoined {
                account_id_hex: account.account_id_hex.clone(),
                account_label: account.label.clone(),
                group_id: invited_group,
            })
            .unwrap();
        // Overflow the ring so the unrecoverable GroupJoined is dropped while
        // the in-flight pass has not yet published its completion marker, then
        // append a retained tail message so awaiting it proves the full ring
        // has drained before publishing the markers below.
        for _ in 0..(RUNTIME_EVENT_CAPACITY + 64) {
            let _ = runtime.events.send(MarmotAppEvent::GroupStateUpdated {
                account_id_hex: account.account_id_hex.clone(),
                account_label: account.label.clone(),
                group_id: group.clone(),
            });
        }
        let mut tail_msg = message(&account, &group, 89);
        if let MarmotAppEvent::MessageReceived(event) = &mut tail_msg {
            event.message.plaintext = "ring drained fence".to_owned();
            event.message.recorded_at = now_secs;
            event.message.received_at = now_secs;
        }
        runtime.events.send(tail_msg).unwrap();
        // Receiving the recovered message and the retained tail message proves
        // the subscription task has already handled `RecvError::Lagged`,
        // recorded the in-flight start watermark, and emptied the ring before
        // the in-flight pass completes below.
        match next_event(&mut subscription).await {
            crate::NotificationSubscriptionEvent::Notification(update) => {
                assert_eq!(update.message_id_hex, Some(format!("{:064x}", 88)));
            }
            other => panic!("expected lag-recovered fence message, got {other:?}"),
        }
        match next_event(&mut subscription).await {
            crate::NotificationSubscriptionEvent::Notification(update) => {
                assert_eq!(update.message_id_hex, Some(format!("{:064x}", 89)));
            }
            other => panic!("expected retained tail fence message, got {other:?}"),
        }

        let in_flight_id = runtime
            .accounts
            .publish_catch_up_completed_for_test(in_flight_start);
        let clean_id = runtime.accounts.publish_catch_up_completed();
        assert!(clean_id > in_flight_id);
        match next_event(&mut subscription).await {
            crate::NotificationSubscriptionEvent::DrainedThrough { catch_up_id: id } => {
                assert_eq!(
                    id, clean_id,
                    "in-flight pass {in_flight_id} whose candidate was dropped by lag must be withheld"
                );
            }
            other => panic!("expected clean post-lag pass marker, got {other:?}"),
        }
        runtime.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_catch_up_accounts_emit_strictly_monotonic_markers() {
        let (_root, app, _account, _group) = catch_up_fixture();
        let runtime = app.runtime();
        let mut subscription = runtime.subscribe_notification_events().unwrap();

        let mut tasks = JoinSet::new();
        for _ in 0..8 {
            let runtime = runtime.clone();
            tasks.spawn(async move {
                runtime
                    .catch_up_accounts_reporting()
                    .await
                    .unwrap()
                    .catch_up_id
            });
        }
        let mut returned_ids = Vec::new();
        while let Some(res) = tasks.join_next().await {
            returned_ids.push(res.unwrap());
        }
        returned_ids.sort_unstable();
        returned_ids.dedup();
        assert_eq!(returned_ids.len(), 8);
        let mut emitted = Vec::new();
        while emitted.len() < returned_ids.len() {
            match next_event(&mut subscription).await {
                crate::NotificationSubscriptionEvent::DrainedThrough { catch_up_id } => {
                    emitted.push(catch_up_id);
                }
                crate::NotificationSubscriptionEvent::Notification(other) => {
                    panic!("unexpected notification in empty concurrent catch-up: {other:?}");
                }
            }
        }
        assert_eq!(
            emitted, returned_ids,
            "the stream must carry every returned id once, in strictly increasing order"
        );
        runtime.shutdown().await;
    }

    // Single-thread runtime is required for tokio::time::pause().
    #[tokio::test]
    async fn collect_notifications_after_wake_includes_delivery_after_catch_up() {
        let (_root, app, account, _group) = catch_up_fixture();
        let runtime = app.runtime();
        // Finish worker startup before measuring the wake's delivery window.
        runtime.catch_up_accounts().await.unwrap();
        tokio::time::pause();
        let mut subscription = runtime.subscribe_notification_events().unwrap();
        let group_id = GroupId::new(vec![0x42; 16]);

        let collect =
            runtime.collect_notifications_after_wake(1_000, NotificationWakeSource::ApnsNse);
        let publish_late_invite = async {
            assert!(matches!(
                next_event(&mut subscription).await,
                crate::NotificationSubscriptionEvent::DrainedThrough { .. }
            ));
            // Live relay delivery can follow the completed catch-up inside the wake budget.
            runtime
                .events
                .send(MarmotAppEvent::GroupJoined {
                    account_id_hex: account.account_id_hex,
                    account_label: account.label,
                    group_id,
                })
                .unwrap();
        };
        let (collected, ()) = tokio::join!(collect, publish_late_invite);

        assert_eq!(collected.error, None);
        assert_eq!(collected.status, NotificationCollectionStatus::NewData);
        let [invite] = collected.notifications.as_slice() else {
            panic!("expected one invitation, got {collected:?}");
        };
        assert_eq!(invite.trigger, crate::NotificationTrigger::GroupInvite);
        assert_eq!(invite.group_id_hex, "42".repeat(16));
        runtime.shutdown().await;
    }

    /// Measures the event-to-marker latency for quiet notification passes (mdk#3863).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "benchmark; run with cargo test -p marmot-app bench_wake_notification_drain_latency -- --ignored --nocapture"]
    async fn bench_wake_notification_drain_latency() {
        const ITERATIONS: usize = 20;

        let (_root, app, account, group) = catch_up_fixture();
        let group_hex = hex::encode(group.as_slice());
        let runtime = app.runtime();
        let mut subscription = runtime.subscribe_notification_events().unwrap();
        let blocked_sender = "bc".repeat(32);
        runtime.block_user("alice", &blocked_sender).await.unwrap();

        let mut samples_us = Vec::with_capacity(ITERATIONS);
        for i in 0..ITERATIONS {
            let event = match i % 4 {
                0 => {
                    app.set_chat_muted("alice", &group_hex, None).unwrap();
                    message(&account, &group, 1000 + i as u64)
                }
                1 => {
                    app.clear_chat_muted("alice", &group_hex).unwrap();
                    let mut blocked_msg = message(&account, &group, 1000 + i as u64);
                    if let MarmotAppEvent::MessageReceived(event) = &mut blocked_msg {
                        event.message.sender = blocked_sender.clone();
                    }
                    blocked_msg
                }
                2 => MarmotAppEvent::GroupStateUpdated {
                    account_id_hex: account.account_id_hex.clone(),
                    account_label: account.label.clone(),
                    group_id: group.clone(),
                },
                _ => {
                    app.set_local_notifications_enabled("alice", false).unwrap();
                    message(&account, &group, 1000 + i as u64)
                }
            };
            let started = Instant::now();
            runtime.events.send(event).unwrap();
            let catch_up_id = runtime
                .catch_up_accounts_reporting()
                .await
                .unwrap()
                .catch_up_id;
            let event = next_event(&mut subscription).await;
            let elapsed_us = started.elapsed().as_micros() as u64;
            assert_eq!(
                event,
                crate::NotificationSubscriptionEvent::DrainedThrough { catch_up_id }
            );
            samples_us.push(elapsed_us);
            app.set_local_notifications_enabled("alice", true).unwrap();
        }

        samples_us.sort_unstable();
        let p50 = samples_us[ITERATIONS / 2] as f64 / 1000.0;
        let p95 = samples_us[(ITERATIONS * 95).div_ceil(100) - 1] as f64 / 1000.0;
        let max = samples_us[ITERATIONS - 1] as f64 / 1000.0;
        println!(
            "MDK_BENCH notification_wake_drain case=subscription_silent_marker iterations={ITERATIONS} p50_ms={p50:.3} p95_ms={p95:.3} max_ms={max:.3}"
        );

        runtime.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_link_activity_reads_only_the_selected_workers_published_view() {
    let root = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relays(root.path(), vec![]);
    let keys = nostr::prelude::Keys::generate();
    let account = app
        .account_home()
        .add_external_signer_account(&keys.public_key().to_hex())
        .unwrap();
    app.account_home().create_account("other").unwrap();
    let runtime = app.runtime();
    let manager = runtime.accounts();
    let (commands, mut received) = crate::runtime::test_worker_channel(1);
    let (sender, read_state) = crate::client::read_state::read_state_channel();
    let (shutdown, stopped) = oneshot::channel();
    manager.workers.lock().await.insert(
        account.account_id_hex.clone(),
        ManagedAccountWorker {
            ready: true,
            handle: tokio::spawn(async move {
                let _ = stopped.await;
            }),
            commands,
            media_admission: Arc::new(Semaphore::new(MEDIA_COMMAND_QUEUE_LIMIT)),
            shutdown,
            unit: Default::default(),
            read_state,
            relay_checks: tokio::sync::watch::channel(Default::default()).1,
            tasks: Default::default(),
            media_audit: crate::media::audit::MediaAuditSink::disabled(),
        },
    );

    // The external account has no signer registered, and its worker does
    // not answer commands. Reads complete without either of them.
    let attempt = crate::DeviceLinkAttempt {
        attempt_id: "known-attempt".to_owned(),
        received_at: 42,
        state: crate::DeviceLinkAttemptState::Pending,
    };
    timeout(Duration::from_secs(5), async {
        let transaction = manager.worker_transactions.lock().await;
        assert_eq!(
            runtime.device_link_activity(&account.label).await.unwrap(),
            None
        );
        sender.publish_for_test(|account| {
            account.device_link_activity = Some(vec![attempt.clone()]);
        });
        assert_eq!(runtime.device_link_activity("other").await.unwrap(), None);
        assert_eq!(
            runtime.device_link_activity(&account.label).await.unwrap(),
            Some(vec![attempt])
        );
        sender.publish_for_test(|account| {
            account.device_link_activity = Some(Vec::new());
        });
        assert_eq!(
            runtime.device_link_activity(&account.label).await.unwrap(),
            Some(Vec::new())
        );
        drop(sender);
        assert_eq!(
            runtime.device_link_activity(&account.label).await.unwrap(),
            None
        );
        drop(transaction);
    })
    .await
    .expect("reading activity must not wait for a worker or reconciliation");
    assert!(matches!(
        received.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert_eq!(manager.workers.lock().await.len(), 1);

    runtime.shutdown().await;
}

// Only the held-transaction fallback checks use the paused clock; SQLite open and shutdown use real time.
#[tokio::test(flavor = "current_thread")]
async fn worker_lookup_skips_reconcile() {
    let root = tempfile::tempdir().unwrap();
    let (app, account) = relayless_alice(root.path());
    let runtime = app.runtime();
    let manager = runtime.accounts();
    let (commands, received) = crate::runtime::test_worker_channel(1);
    let (shutdown, stopped) = oneshot::channel();
    manager.workers.lock().await.insert(
        account.account_id_hex.clone(),
        ManagedAccountWorker {
            ready: true,
            handle: tokio::spawn(async move {
                let _ = stopped.await;
            }),
            commands: commands.clone(),
            media_admission: Arc::new(Semaphore::new(MEDIA_COMMAND_QUEUE_LIMIT)),
            shutdown,
            unit: Default::default(),
            read_state: Default::default(),
            relay_checks: tokio::sync::watch::channel(Default::default()).1,
            tasks: Default::default(),
            media_audit: crate::media::audit::MediaAuditSink::disabled(),
        },
    );
    // A lifecycle transaction for another account must not hold up this worker.
    let transaction = manager.worker_transactions.lock().await;
    let found = timeout(Duration::from_secs(5), async {
        assert!(
            manager
                .worker_commands("alice")
                .await?
                .same_channel(&commands)
        );
        assert!(
            manager
                .worker_commands_for_setup("alice")
                .await?
                .same_channel(&commands)
        );
        manager.media_worker_commands("alice").await
    })
    .await
    .unwrap()
    .unwrap();
    assert!(found.0.same_channel(&commands));
    drop(found);

    tokio::time::pause();
    for ready in [false, true] {
        manager
            .workers
            .lock()
            .await
            .get_mut(&account.account_id_hex)
            .unwrap()
            .ready = ready;
        manager.set_account_tearing_down(&account.account_id_hex, ready);
        assert!(
            timeout(Duration::from_millis(10), manager.worker_commands("alice"))
                .await
                .is_err()
        );
    }
    manager.set_account_tearing_down(&account.account_id_hex, false);
    drop(received);
    assert!(
        timeout(Duration::from_millis(10), manager.worker_commands("alice"))
            .await
            .is_err()
    );
    let worker = manager
        .workers
        .lock()
        .await
        .remove(&account.account_id_hex)
        .unwrap();
    assert!(
        timeout(Duration::from_millis(10), manager.worker_commands("alice"))
            .await
            .is_err()
    );
    tokio::time::resume();
    drop(transaction);
    worker.shutdown().await;
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn message_journey_early_errors() {
    let root = tempfile::tempdir().unwrap();
    let runtime = MarmotApp::with_relays(root.path(), vec![]).runtime();
    let group = GroupId::new(vec![1; 16]);

    for expected_failures in [2, 4] {
        assert!(
            runtime
                .send_message("missing", &group, vec![])
                .await
                .is_err()
        );
        assert!(
            runtime
                .accounts
                .send_app_event(
                    "missing",
                    &group,
                    AppMessageIntent::Chat {
                        content: String::new()
                    },
                )
                .await
                .is_err()
        );
        let snapshot = runtime.app_performance_snapshot();
        assert_eq!(
            snapshot.outbound_message_response.attempts,
            expected_failures
        );
        assert_eq!(
            snapshot.outbound_message_response.failures,
            expected_failures
        );
        assert_eq!(snapshot.outbound_message_response.successes, 0);
        assert_eq!(snapshot.outbound_message_queue_wait.attempts, 0);

        // Repeat after shutdown to cover lifecycle rejection before account lookup.
        runtime.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cast_poll_vote_rejects_unknown_closed_and_invalid_selections_before_send() {
    let root = tempfile::tempdir().unwrap();
    let (app, account) = relayless_alice(root.path());
    let runtime = app.runtime();
    let group = GroupId::new(vec![1; 16]);
    let group_id_hex = hex::encode(group.as_slice());

    let error = runtime
        .cast_poll_vote(&account.label, &group, "11".repeat(32), vec!["0".into()])
        .await
        .unwrap_err();
    assert!(
        matches!(&error, AppError::InvalidAppMessagePayload(message) if message.contains("valid locally accepted poll")),
        "unexpected error: {error:?}"
    );

    let now = crate::unix_now_seconds();
    let record_poll = |message_id_hex: String, created_at: u64, ends_at: u64| {
        app.record_account_app_event(
            &account.label,
            &AppMessageProjection {
                authority: None,
                message_id_hex,
                source_message_id_hex: None,
                direction: "received".into(),
                group_id_hex: group_id_hex.clone(),
                sender: "22".repeat(32),
                plaintext: "Drink?".into(),
                kind: cgka_traits::MARMOT_APP_EVENT_KIND_POLL,
                tags: cgka_traits::poll_tags(
                    created_at,
                    "Drink?",
                    &["Tea".into(), "Coffee".into()],
                    cgka_traits::PollType::SingleChoice,
                    Some(ends_at),
                )
                .unwrap(),
                source_epoch: Some(1),
                retention: None,
                recorded_at: Some(created_at),
                origin_commit_id: None,
                moderation_grant: false,
            },
        )
        .unwrap();
    };

    let closed_poll_id = "33".repeat(32);
    record_poll(
        closed_poll_id.clone(),
        now.saturating_sub(60),
        now.saturating_sub(1),
    );
    let error = runtime
        .cast_poll_vote(
            &account.label,
            &group,
            closed_poll_id.clone(),
            vec!["0".into()],
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&error, AppError::InvalidAppMessagePayload(message) if message == "poll is closed"),
        "unexpected error: {error:?}"
    );
    let error = runtime
        .withdraw_poll_vote(&account.label, &group, closed_poll_id)
        .await
        .unwrap_err();
    assert!(
        matches!(error, AppError::InvalidAppMessagePayload(message) if message == "poll is closed")
    );

    let open_poll_id = "44".repeat(32);
    record_poll(open_poll_id.clone(), now, now.saturating_add(60));
    for options in [vec!["missing".into()], Vec::new()] {
        let error = runtime
            .cast_poll_vote(&account.label, &group, open_poll_id.clone(), options)
            .await
            .unwrap_err();
        assert!(matches!(error, AppError::InvalidAppMessagePayload(message)
            if message == "poll response contains an invalid selection"));
    }

    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn polls_can_be_created_and_voted_in_direct_and_group_conversations() {
    let root = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(root.path());
    let alice = home.create_account("alice").unwrap();
    let bob = home.create_account("bob").unwrap();
    let carol = home.create_account("carol").unwrap();
    let dave = home.create_account("dave").unwrap();
    let erin = home.create_account("erin").unwrap();
    let app = MarmotApp::with_relay(root.path(), "wss://polls.example")
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    for member in [&bob, &carol, &dave, &erin] {
        remember_test_member_inbox(&app, &member.account_id_hex, "wss://polls.example");
        app.client(&member.label)
            .await
            .unwrap()
            .publish_key_package()
            .await
            .unwrap();
    }
    let (direct, named_pair, group) = {
        let mut alice = app.client("alice").await.unwrap();
        let direct = alice
            .create_group("", &[bob.account_id_hex.as_str()])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let named_pair = alice
            .create_group("Design", &[erin.account_id_hex.as_str()])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let group = alice
            .create_group(
                "Poll group",
                &[carol.account_id_hex.as_str(), dave.account_id_hex.as_str()],
            )
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        (direct, named_pair, group)
    };

    let runtime = app.runtime();
    let direct_poll = runtime
        .create_poll(
            "alice",
            &direct,
            "Tea?".into(),
            vec!["Yes".into(), "No".into()],
            cgka_traits::PollType::SingleChoice,
            None,
        )
        .await
        .unwrap();
    assert_eq!(direct_poll.message_ids.len(), 1);
    let created_direct_poll_id = direct_poll.message_ids[0].clone();
    runtime
        .cast_poll_vote(
            "alice",
            &direct,
            created_direct_poll_id.clone(),
            vec!["1".into()],
        )
        .await
        .unwrap();
    let projected_direct = runtime
        .timeline_message(
            "alice",
            &hex::encode(direct.as_slice()),
            &created_direct_poll_id,
        )
        .unwrap()
        .unwrap()
        .poll
        .unwrap();
    assert_eq!(projected_direct.local_selection, ["1"]);
    assert_eq!(projected_direct.participants, 1);
    assert_eq!(projected_direct.options[0].votes, 0);
    assert_eq!(projected_direct.options[1].votes, 1);
    // Direct conversations retain the ordinary poll validation and target scope.
    assert!(
        runtime
            .create_poll(
                "alice",
                &direct,
                "Tea?".into(),
                vec!["Yes".into()],
                cgka_traits::PollType::SingleChoice,
                None,
            )
            .await
            .is_err()
    );
    assert!(
        runtime
            .cast_poll_vote(
                "alice",
                &named_pair,
                created_direct_poll_id.clone(),
                vec!["1".into()]
            )
            .await
            .is_err()
    );
    runtime
        .withdraw_poll_vote("alice", &direct, created_direct_poll_id.clone())
        .await
        .unwrap();
    let cleared = runtime
        .timeline_message(
            "alice",
            &hex::encode(direct.as_slice()),
            &created_direct_poll_id,
        )
        .unwrap()
        .unwrap()
        .poll
        .unwrap();
    assert!(cleared.local_selection.is_empty());
    assert_eq!(cleared.participants, 0);
    assert_eq!(cleared.options[1].votes, 0);
    let named_pair_poll = runtime
        .create_poll(
            "alice",
            &named_pair,
            "Tea?".into(),
            vec!["Yes".into(), "No".into()],
            cgka_traits::PollType::SingleChoice,
            None,
        )
        .await
        .unwrap();
    assert_eq!(named_pair_poll.message_ids.len(), 1);
    let direct_poll_id = "88".repeat(32);
    let now = crate::unix_now_seconds();
    app.record_account_app_event(
        "alice",
        &AppMessageProjection {
            authority: None,
            message_id_hex: direct_poll_id.clone(),
            source_message_id_hex: None,
            direction: "received".into(),
            group_id_hex: hex::encode(direct.as_slice()),
            sender: bob.account_id_hex.clone(),
            plaintext: "Tea?".into(),
            kind: cgka_traits::MARMOT_APP_EVENT_KIND_POLL,
            tags: cgka_traits::poll_tags(
                now,
                "Tea?",
                &["Yes".into(), "No".into()],
                cgka_traits::PollType::SingleChoice,
                None,
            )
            .unwrap(),
            source_epoch: Some(0),
            retention: None,
            recorded_at: Some(now),
            origin_commit_id: None,
            moderation_grant: false,
        },
    )
    .unwrap();
    let direct_vote = runtime
        .cast_poll_vote("alice", &direct, direct_poll_id, vec!["0".into()])
        .await
        .unwrap();
    assert_eq!(direct_vote.message_ids.len(), 1);

    let poll = runtime
        .create_poll(
            "alice",
            &group,
            "Tea?".into(),
            vec!["Yes".into(), "No".into()],
            cgka_traits::PollType::SingleChoice,
            None,
        )
        .await
        .unwrap();
    let poll_id = poll.message_ids[0].clone();
    runtime
        .cast_poll_vote("alice", &group, poll_id.clone(), vec!["1".into()])
        .await
        .unwrap();

    let projected = runtime
        .timeline_message("alice", &hex::encode(group.as_slice()), &poll_id)
        .unwrap()
        .unwrap()
        .poll
        .unwrap();
    assert_eq!(projected.local_selection, ["1"]);
    assert_eq!(projected.participants, 1);
    assert_eq!(projected.options[0].votes, 0);
    assert_eq!(projected.options[1].votes, 1);
    assert_eq!(
        runtime
            .poll_votes("alice", &hex::encode(group.as_slice()), &poll_id, None, 100)
            .unwrap()
            .votes
            .into_iter()
            .map(|vote| (vote.voter, vote.option_ids))
            .collect::<Vec<_>>(),
        [(alice.account_id_hex.clone(), vec!["1".to_owned()])]
    );

    let group_id_hex = hex::encode(group.as_slice());
    app.record_account_app_event(
        "alice",
        &AppMessageProjection {
            authority: None,
            message_id_hex: "77".repeat(32),
            source_message_id_hex: None,
            direction: "received".into(),
            group_id_hex: group_id_hex.clone(),
            sender: alice.account_id_hex,
            plaintext: String::new(),
            kind: cgka_traits::MARMOT_APP_EVENT_KIND_POLL_RESPONSE,
            tags: cgka_traits::poll_response_tags(&poll_id, &["0".into()]).unwrap(),
            source_epoch: Some(1),
            retention: None,
            recorded_at: Some(crate::unix_now_seconds() + 600),
            origin_commit_id: None,
            moderation_grant: false,
        },
    )
    .unwrap();
    let error = runtime
        .withdraw_poll_vote("alice", &group, poll_id.clone())
        .await
        .unwrap_err();
    assert!(matches!(error, AppError::InvalidAppMessagePayload(message)
        if message == "poll withdrawal timestamp precedes the current vote"));
    let poll = runtime
        .timeline_message("alice", &group_id_hex, &poll_id)
        .unwrap()
        .unwrap()
        .poll
        .unwrap();
    assert_eq!(poll.local_selection, ["0"]);

    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_diagnostics_executor_keeps_exporters_stopped() {
    let root = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relays(root.path(), vec![]);
    let runtime = app.runtime();
    runtime.start().await.unwrap();
    runtime.shared.diagnostics_executor.lock().unwrap().take();

    // A broken startup ordering must disable optional delivery, not panic in a host setter.
    runtime.set_usage_diagnostics_consent(true).unwrap();
    assert!(runtime.shared.product_worker.lock().unwrap().is_none());

    #[cfg(feature = "otlp-export")]
    {
        let config = RelayTelemetryExportConfig {
            authorization_bearer_token: Some("test-token".into()),
            resource: Some(crate::RelayTelemetryResource {
                service_version: "1.0".into(),
                service_instance_id: app.telemetry_install_id().unwrap(),
                deployment_environment: "test".into(),
                tenant: "test".into(),
                os_type: "test".into(),
                os_version: "1".into(),
                device_model_identifier: None,
            }),
            ..RelayTelemetryExportConfig::enabled("https://collector.example/v1/metrics")
        };
        assert!(transport_nostr::RelayExportGate::export_allowed(&config));
        runtime.shared.configure_relay_telemetry_exporter(config);
        assert!(
            runtime
                .shared
                .relay_telemetry_exporter
                .lock()
                .unwrap()
                .is_none()
        );
    }
    runtime.shutdown_and_close().await.unwrap();
}

fn profile_relay_status(
    publish_relays: &[&str],
    bootstrap_relays: &[&str],
) -> AccountRelayListStatus {
    let mut status = AccountRelayListStatus {
        complete: false,
        missing: Vec::new(),
        default_relays: Vec::new(),
        bootstrap_relays: bootstrap_relays
            .iter()
            .map(|relay| (*relay).to_owned())
            .collect(),
        nip65: crate::AccountRelayListState {
            relays: publish_relays
                .iter()
                .map(|relay| (*relay).to_owned())
                .collect(),
            write_relays: publish_relays
                .iter()
                .map(|relay| (*relay).to_owned())
                .collect(),
            ..crate::AccountRelayListState::empty_for_kind(crate::KIND_NIP65_RELAY_LIST)
        },
        inbox: crate::AccountRelayListState::empty_for_kind(crate::KIND_MARMOT_INBOX_RELAY_LIST),
    };
    status.refresh();
    status
}

#[test]
fn thread_reply_context_names_root_and_parent_or_none() {
    use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MARMOT_APP_EVENT_KIND_DELETE};
    use cgka_traits::{MARMOT_APP_EVENT_KIND_POLL, NIP22_COMMENT_KIND};

    let dir = tempfile::tempdir().unwrap();
    let (app, _account) = relayless_alice(dir.path());
    let group = GroupId::new(vec![0xEE; 16]);
    let [bob, carol, dave] = ["b0", "ca", "da"].map(|byte| byte.repeat(32));
    let [root, reply, gone, hinted, below_hint, unhinted, deleted] =
        ["01", "02", "03", "04", "05", "06", "07"].map(|byte| byte.repeat(32));
    let storage = app.account_storage("alice").unwrap().app_storage();
    let record = |id: &str, sender: &str, kind: u64, tags: &[&[&str]]| {
        storage
            .record_app_event(&storage_sqlite::StoredAppEvent {
                group_id_hex: hex::encode(group.as_slice()),
                message_id_hex: id.to_owned(),
                source_message_id_hex: None,
                source_epoch: None,
                direction: "received".into(),
                sender: sender.to_owned(),
                plaintext: "text".into(),
                kind,
                tags: tags
                    .iter()
                    .map(|tag| tag.iter().map(|value| (*value).to_owned()).collect())
                    .collect(),
                recorded_at: 1,
                received_at: 1,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
    };
    record(&root, &bob, MARMOT_APP_EVENT_KIND_CHAT, &[]);
    record(
        &reply,
        &carol,
        NIP22_COMMENT_KIND,
        &[
            &["E", &root],
            &["K", "9"],
            &["P", &bob],
            &["e", &root],
            &["k", "9"],
        ],
    );
    // This device never stored `gone`; `hinted` carries its kind and author.
    record(
        &hinted,
        &carol,
        NIP22_COMMENT_KIND,
        &[
            &["E", &gone],
            &["K", "1068"],
            &["P", &bob],
            &["e", &gone],
            &["k", "1068"],
        ],
    );
    record(
        &below_hint,
        &dave,
        NIP22_COMMENT_KIND,
        &[&["e", &hinted], &["k", "1111"]],
    );
    record(
        &unhinted,
        &carol,
        NIP22_COMMENT_KIND,
        &[&["E", &gone], &["e", &gone], &["k", "9"]],
    );
    record(&deleted, &bob, MARMOT_APP_EVENT_KIND_CHAT, &[]);
    record(
        &"08".repeat(32),
        &bob,
        MARMOT_APP_EVENT_KIND_DELETE,
        &[&["e", &deleted]],
    );

    let runtime = app.runtime();
    let context = |parent: &str| {
        runtime
            .thread_reply_context("alice", &group, parent)
            .unwrap()
            .map(|context| {
                (
                    context.root_message_id,
                    context.root_kind,
                    context.root_author,
                    context.parent_kind,
                    context.parent_author,
                )
            })
    };
    assert_eq!(
        context(&root),
        Some((
            root.clone(),
            MARMOT_APP_EVENT_KIND_CHAT,
            bob.clone(),
            MARMOT_APP_EVENT_KIND_CHAT,
            bob.clone(),
        )),
        "a parent outside any thread is the root"
    );
    assert_eq!(
        context(&reply),
        Some((
            root.clone(),
            MARMOT_APP_EVENT_KIND_CHAT,
            bob.clone(),
            NIP22_COMMENT_KIND,
            carol.clone(),
        )),
        "a parent in a thread passes its root on"
    );
    assert_eq!(
        context(&below_hint),
        Some((
            gone.clone(),
            MARMOT_APP_EVENT_KIND_POLL,
            bob.clone(),
            NIP22_COMMENT_KIND,
            dave.clone(),
        )),
        "an ancestor's K/P names a root this device does not store"
    );
    for (parent, case) in [
        (&gone, "a missing parent"),
        (&deleted, "a deleted parent"),
        (&unhinted, "a root without a stored row or K/P"),
    ] {
        assert_eq!(context(parent), None, "{case}");
    }
    storage
        .execute_batch_for_test("DROP TABLE message_timeline")
        .unwrap();
    assert!(
        matches!(
            runtime.thread_reply_context("alice", &group, &root),
            Err(AppError::Storage(_))
        ),
        "a storage failure is not reported as an unavailable parent"
    );
}

#[test]
fn account_profile_publish_endpoint_selection_centralizes_fallback_and_safety() {
    let directory = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relay(directory.path(), "wss://configured.example");

    let populated = profile_relay_status(&["wss://publish.example"], &["wss://bootstrap.example"]);
    assert_eq!(
        app.account_profile_publish_endpoints(&populated).unwrap(),
        vec![TransportEndpoint("wss://publish.example".into())]
    );

    let empty_publish = profile_relay_status(&[], &["wss://bootstrap.example"]);
    assert_eq!(
        app.account_profile_publish_endpoints(&empty_publish)
            .unwrap(),
        vec![TransportEndpoint("wss://bootstrap.example".into())]
    );

    let retired = format!("wss://{}", crate::retired_relay_hosts()[0]);
    let unsafe_with_safe_sibling = profile_relay_status(
        &["not-a-relay", retired.as_str(), "wss://safe.example"],
        &["wss://bootstrap.example"],
    );
    assert_eq!(
        app.account_profile_publish_endpoints(&unsafe_with_safe_sibling)
            .unwrap(),
        vec![TransportEndpoint("wss://safe.example".into())]
    );

    let unsafe_publish_with_safe_bootstrap = profile_relay_status(
        &["not-a-relay", retired.as_str()],
        &["wss://bootstrap.example"],
    );
    assert_eq!(
        app.account_profile_publish_endpoints(&unsafe_publish_with_safe_bootstrap)
            .unwrap(),
        vec![TransportEndpoint("wss://bootstrap.example".into())]
    );

    let unusable = profile_relay_status(&[], &["not-a-relay", retired.as_str()]);
    assert!(matches!(
        app.account_profile_publish_endpoints(&unusable),
        Err(AppError::RelayDirectory(message))
            if message == "account relay configuration has no usable profile publication endpoints"
    ));
}

#[test]
fn account_profile_publish_endpoint_selection_matches_canonical_outbox_fallback() {
    let directory = tempfile::tempdir().unwrap();
    let home = AccountHome::open(directory.path());
    let account = home.create_account("alice").unwrap();
    let app = MarmotApp::with_relay(directory.path(), "wss://configured.example");
    // `refresh()` creates the production cache shape. A distinct default list
    // represents a compatibility snapshot from an older cache schema; when
    // both fallback lists exist, canonical publication still picks bootstrap.
    let mut status = profile_relay_status(&[], &["wss://bootstrap.example"]);
    status.default_relays = vec!["wss://default.example".into()];
    app.directory()
        .remember_directory_relay_lists(&account.account_id_hex, &status)
        .unwrap();

    let bootstrap = AccountRelayListBootstrap::new(
        status
            .default_relays
            .iter()
            .cloned()
            .map(TransportEndpoint)
            .collect(),
        status
            .bootstrap_relays
            .iter()
            .cloned()
            .map(TransportEndpoint)
            .collect(),
    );
    let canonical = app.outbox_endpoints(
        &account.account_id_hex,
        publish_endpoints_from_bootstrap(&bootstrap),
    );

    assert_eq!(
        app.account_profile_publish_endpoints(&status).unwrap(),
        canonical
    );
    assert_eq!(
        canonical,
        vec![TransportEndpoint("wss://bootstrap.example".into())]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_owned_profile_publish_rejects_signed_out_and_stopped_accounts() {
    let directory = tempfile::tempdir().unwrap();
    let home = AccountHome::open(directory.path());
    let account = home.create_account("alice").unwrap();
    home.set_account_signed_out(&account.label, true).unwrap();
    let app = MarmotApp::with_relay(directory.path(), "wss://relay.example");
    let runtime = MarmotAppRuntime::new(app);

    let signed_out = runtime
        .publish_user_profile_using_account_relays(&account.label, UserProfileMetadata::default())
        .await
        .expect_err("signed-out account must not publish");
    assert!(
        matches!(
            signed_out,
            AppError::RelayDirectory(ref message) if message == "account is signed out"
        ),
        "unexpected signed-out error: {signed_out:?}"
    );

    runtime.shutdown().await;
    let stopped = runtime
        .publish_user_profile_using_account_relays(&account.label, UserProfileMetadata::default())
        .await
        .expect_err("stopped runtime must not publish");
    assert!(matches!(stopped, AppError::RuntimeStopping));
}

/// Once the device group unlinks this device, its worker stops and the
/// runtime deactivates the account: hosts hear `DeviceUnlinked`, the account
/// lists as unlinked and signed out, neither signing in nor reconciling starts
/// it again, and wiping it skips the leave and slot stages (mdk#2628 D67).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unlinked_device_stops_its_account_for_good() {
    let root = tempfile::tempdir().unwrap();
    let account = AccountHome::open(root.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(root.path(), "wss://unlink.example")
        .with_test_relay_client(relay.clone());
    let runtime = app.runtime();
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();
    let managed = || runtime.accounts().managed_accounts().unwrap().remove(0);
    assert!(managed().running && !managed().unlinked);

    // Hosts hear the unlink only once the account is signed out, so one that
    // wipes and signs in again on hearing it never meets the deactivation.
    // While the lifecycle lock is held the deactivation waits, and the event
    // with it.
    let worker_transactions = runtime.accounts().worker_transactions.clone();
    let held = worker_transactions.lock().await;
    runtime
        .accounts()
        .unlink_device_for_test("alice")
        .await
        .unwrap();
    async fn device_unlinked(events: &mut broadcast::Receiver<MarmotAppEvent>, account_id: &str) {
        loop {
            if let Ok(MarmotAppEvent::DeviceUnlinked { account_id_hex, .. }) = events.recv().await
                && account_id_hex == account_id
            {
                break;
            }
        }
    }
    let telemetry = runtime.shared.observer.performance();
    let lock_wait_in_flight = || {
        telemetry
            .snapshot()
            .runtime_operations
            .into_iter()
            .find(|sample| sample.operation == RuntimeOp::LifecycleLockWait)
            .map_or(0, |sample| sample.in_flight)
    };
    timeout(Duration::from_secs(5), async {
        while lock_wait_in_flight() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("deactivation waits on the held lifecycle transaction");
    loop {
        match events.try_recv() {
            Ok(event) => assert!(
                !matches!(
                    event,
                    MarmotAppEvent::DeviceUnlinked { ref account_id_hex, .. }
                        if account_id_hex == &account.account_id_hex
                ),
                "no host hears the unlink before the account is signed out"
            ),
            Err(broadcast::error::TryRecvError::Empty) => break,
            Err(error) => panic!("unexpected runtime event stream error: {error}"),
        }
    }
    drop(held);

    timeout(
        Duration::from_secs(10),
        device_unlinked(&mut events, &account.account_id_hex),
    )
    .await
    .expect("hosts hear the unlink");
    let unlinked = managed();
    assert!(!unlinked.running && unlinked.unlinked && unlinked.signed_out);

    assert!(matches!(
        runtime.sign_in_account("alice").await,
        Err(AppError::AccountHome(AccountHomeError::AccountUnlinked(_)))
    ));
    runtime.reconcile_accounts().await.unwrap();
    assert!(!managed().running);

    let keys = app.account_home().load_signing_keys("alice").unwrap();
    let attempted = relay.attempted_events().len();
    let outcome = runtime.sign_out_and_wipe("alice").await.unwrap();
    assert_eq!(outcome.groups_left, 0);
    assert!(outcome.group_leave_failures.is_empty());
    assert_eq!(outcome.key_packages_deleted, 0);
    assert!(outcome.key_package_failures.is_empty());
    assert!(outcome.local_cleanup.completed);
    assert_eq!(
        relay.attempted_events().len(),
        attempted,
        "an unlinked wipe sends nothing"
    );
    assert!(app.account_home().accounts().unwrap().is_empty());

    // The account's publish stop went with it: linked again here, it
    // publishes.
    let published = Arc::new(tokio::sync::Notify::new());
    let notify_published = published.clone();
    *relay.on_published.lock().unwrap() = Some(Box::new(move |_| {
        notify_published.notify_waiters();
    }));
    app.account_home()
        .import_nostr_account_idempotent(&keys.secret_key().to_secret_hex())
        .unwrap();
    runtime.reconcile_accounts().await.unwrap();
    timeout(Duration::from_secs(10), async {
        loop {
            let notified = published.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if relay.attempted_events().len() > attempted {
                break;
            }
            notified.await;
        }
    })
    .await
    .expect("the account linked again publishes");
    runtime.shutdown().await;
}

/// A secret store whose signing keys cannot be removed.
struct FailSecretRemoval(marmot_account::LocalFileSecretStore);
impl marmot_account::AccountSecretStore for FailSecretRemoval {
    fn has_secret_for_label(&self, label: &str) -> marmot_account::AccountHomeResult<bool> {
        self.0.has_secret_for_label(label)
    }
    fn write_secret(
        &self,
        account: &marmot_account::AccountSummary,
        keys: &nostr::prelude::Keys,
    ) -> marmot_account::AccountHomeResult<()> {
        self.0.write_secret(account, keys)
    }
    fn load_secret(
        &self,
        account: &marmot_account::AccountSummary,
    ) -> marmot_account::AccountHomeResult<nostr::prelude::Keys> {
        self.0.load_secret(account)
    }
    fn write_raw_secret(
        &self,
        account: &marmot_account::AccountSummary,
        secret: &[u8; 32],
    ) -> marmot_account::AccountHomeResult<()> {
        self.0.write_raw_secret(account, secret)
    }
    fn load_raw_secret(
        &self,
        account: &marmot_account::AccountSummary,
    ) -> marmot_account::AccountHomeResult<zeroize::Zeroizing<[u8; 32]>> {
        self.0.load_raw_secret(account)
    }
    fn remove_secret(
        &self,
        _account: &marmot_account::AccountSummary,
    ) -> marmot_account::AccountHomeResult<()> {
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into())
    }
}

impl FailSecretRemoval {
    fn new(root: &std::path::Path) -> Arc<Self> {
        Arc::new(Self(marmot_account::LocalFileSecretStore::new(root)))
    }
}

/// Two wipes the last process did not finish. Each one's secret cannot be
/// removed, and the first failure does not keep the second account here.
#[test]
fn a_start_finishes_every_noted_wipe_although_one_fails() {
    let root = tempfile::tempdir().unwrap();
    let home =
        || AccountHome::open_with_secret_store(root.path(), FailSecretRemoval::new(root.path()));
    for label in ["alice", "bob", "carol"] {
        let account = home().create_account(label).unwrap();
        if label != "carol" {
            home().note_wipe_request(&account).unwrap();
        }
    }
    let app = MarmotApp::try_with_relays_and_account_home_and_config(
        root.path(),
        Vec::new(),
        home(),
        crate::MarmotAppConfig::white_noise(),
    )
    .unwrap();
    let left = app.account_home().accounts().unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].label, "carol");
}

/// One identity under two labels has two directories. Giving up the wipes of
/// both takes back both notes, or the next start would remove one of them.
#[tokio::test]
async fn giving_up_the_wipes_of_two_labels_of_one_identity_takes_back_both_notes() {
    let root = tempfile::tempdir().unwrap();
    let store = Arc::new(marmot_account::LocalFileSecretStore::new(root.path()));
    let home = AccountHome::open_with_secret_store(root.path(), store);
    let secret = nostr::prelude::Keys::generate()
        .secret_key()
        .to_secret_hex();
    let [one, two] = ["one", "two"].map(|label| home.import_account(label, &secret).unwrap());
    let app = MarmotApp::with_relays_and_account_home(root.path(), Vec::new(), home.clone());
    let runtime = MarmotAppRuntime::new(app.unwrap());

    let wipes = [&one, &two].map(|account| WipeRequest::record(&runtime, account));
    assert_eq!(home.accounts_to_wipe().unwrap().len(), 2);
    drop(wipes);
    assert!(home.accounts_to_wipe().unwrap().is_empty());
}

/// The wipe of an unlinked account commits its removal, then fails to remove
/// its secret. The account is gone all the same, so its publish stop goes
/// with it: the same account linked again here publishes (mdk#2628 D67).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unlinked_wipe_that_keeps_its_secret_still_lets_a_new_link_publish() {
    let root = tempfile::tempdir().unwrap();
    let home =
        AccountHome::open_with_secret_store(root.path(), FailSecretRemoval::new(root.path()));
    home.create_account("alice").unwrap();
    let keys = home.load_signing_keys("alice").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relays_and_account_home_and_config(
        root.path(),
        vec!["wss://unlink.example".to_owned()],
        home,
        crate::MarmotAppConfig::white_noise().with_dev_settlement_quiescence_ms(0),
    )
    .unwrap()
    .with_test_relay_client(relay.clone());
    let runtime = app.runtime();
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();
    let managed = || runtime.accounts().managed_accounts().unwrap();
    runtime
        .accounts()
        .unlink_device_for_test("alice")
        .await
        .unwrap();
    timeout(Duration::from_secs(10), async {
        loop {
            match events.recv().await {
                Ok(MarmotAppEvent::DeviceUnlinked { .. }) => break,
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => {
                    panic!("runtime event stream closed before DeviceUnlinked")
                }
            }
        }
    })
    .await
    .expect("the runtime deactivates the account");
    assert!(!managed()[0].running);

    let outcome = runtime.sign_out_and_wipe("alice").await.unwrap();
    assert!(!outcome.local_cleanup.completed, "the secret is kept");
    assert!(app.account_home().accounts().unwrap().is_empty());

    let attempted = relay.attempted_events().len();
    let published = Arc::new(tokio::sync::Notify::new());
    let notify_published = published.clone();
    *relay.on_published.lock().unwrap() = Some(Box::new(move |_| {
        notify_published.notify_waiters();
    }));
    app.account_home()
        .import_nostr_account_idempotent(&keys.secret_key().to_secret_hex())
        .unwrap();
    runtime.reconcile_accounts().await.unwrap();
    timeout(Duration::from_secs(10), async {
        loop {
            let notified = published.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if relay.attempted_events().len() > attempted {
                break;
            }
            notified.await;
        }
    })
    .await
    .expect("the account linked again publishes");
    runtime.shutdown().await;
}

/// Signing out on a single device keeps its leaf in a chat its account is
/// the last admin of: the account cannot step down there, and an admin's
/// SelfRemove is refused. The wipe reports the chat with that reason, sends
/// nothing to it, and still wipes (mdk#2818).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wipe_keeps_a_chat_its_account_is_the_last_admin_of() {
    let root = tempfile::tempdir().unwrap();
    AccountHome::open(root.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(root.path(), "wss://relay.example")
        .with_test_relay_client(relay.clone());
    let runtime = app.runtime();
    runtime.reconcile_accounts().await.unwrap();
    let group = runtime
        .create_group("alice", "sole admin", &[], None)
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let attempted = relay.attempted_events().len();

    let outcome = runtime.sign_out_and_wipe("alice").await.unwrap();
    assert_eq!(outcome.groups_left, 0);
    assert_eq!(
        outcome.group_leave_failures,
        [GroupLeaveFailure {
            group_id_hex: hex::encode(group.as_slice()),
            reason: "account is the chat's last admin".to_owned(),
        }]
    );
    assert!(outcome.local_cleanup.completed);
    assert!(
        relay.attempted_events()[attempted..]
            .iter()
            .all(|event| event.kind != 445),
        "nothing goes to the kept chat"
    );
    runtime.shutdown().await;
}

#[test]
fn generated_setup_context_round_trips_inbox_relays_and_reads_legacy_contexts() {
    let request = AccountSetupRequest {
        default_relays: vec![TransportEndpoint("wss://default.example".into())],
        bootstrap_relays: vec![TransportEndpoint("wss://bootstrap.example".into())],
        inbox_relays: vec![TransportEndpoint("wss://inbox.example".into())],
        ..AccountSetupRequest::default()
    };
    let context = GeneratedAccountSetupContext::from_request(&request);
    let restored: GeneratedAccountSetupContext =
        serde_json::from_slice(&serde_json::to_vec(&context).unwrap()).unwrap();
    assert_eq!(restored.request().inbox_relays, request.inbox_relays);

    // A context persisted before separate inbox relays resumes with one list.
    let mut legacy = serde_json::to_value(&context).unwrap();
    legacy.as_object_mut().unwrap().remove("inbox_relays");
    let legacy: GeneratedAccountSetupContext = serde_json::from_value(legacy).unwrap();
    assert!(legacy.request().inbox_relays.is_empty());
    assert_eq!(legacy.request().default_relays, request.default_relays);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_import_relay_discovery_does_not_publish_default_lists() {
    let directory = tempfile::tempdir().unwrap();
    let home = AccountHome::open(directory.path());
    let keys = nostr::prelude::Keys::generate();
    let imported = home
        .import_nostr_account_idempotent(&keys.secret_key().to_secret_hex())
        .unwrap();
    let account = imported.account().clone();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(directory.path(), "wss://relay.example")
        .with_test_relay_client(relay.clone());
    let runtime = MarmotAppRuntime::new(app);

    let error = runtime
        .accounts
        .setup_relay_lists_for_account(
            &account,
            &AccountSetupRequest {
                default_relays: vec![TransportEndpoint("wss://relay.example".into())],
                // A non-WebSocket bootstrap endpoint makes the bounded
                // fallback discovery fail before any dial.
                bootstrap_relays: vec![TransportEndpoint("https://directory.invalid".into())],
                publish_missing_relay_lists: true,
                ..AccountSetupRequest::default()
            },
            true,
            None,
            &crate::nip46::Login::default(),
        )
        .await
        .expect_err("failed discovery must not become a write of request defaults");

    // A failed lookup is retryable uncertainty, not confirmed missing lists.
    assert!(
        matches!(error, AppError::RelayDirectory(ref message) if message.starts_with("fetch relay lists:")),
        "{error:?}"
    );
    assert!(relay.attempted_events().is_empty());

    let missing = runtime
        .accounts
        .app
        .account_relay_list_status(&account.label)
        .unwrap();
    runtime
        .accounts
        .setup_relay_lists_for_account(
            &account,
            &AccountSetupRequest {
                default_relays: vec![TransportEndpoint("wss://relay.example".into())],
                publish_missing_relay_lists: true,
                ..AccountSetupRequest::default()
            },
            true,
            Some(missing),
            &crate::nip46::Login::default(),
        )
        .await
        .expect("confirmed missing lists can be published");
    let attempts = relay.attempted_events();
    for kind in [10002, 10050] {
        assert!(attempts.iter().any(|event| event.kind == kind));
    }
}

#[test]
fn message_subscription_seen_ids_are_bounded_to_recent_ids() {
    let mut seen =
        MessageSubscriptionSeenIds::from_ids((0..5).map(|index| format!("message-{index}")), 3);

    assert_eq!(seen.len(), 3);
    assert!(!seen.contains("message-0"));
    assert!(!seen.contains("message-1"));
    assert!(seen.contains("message-2"));
    assert!(seen.contains("message-4"));
    assert!(!seen.insert("message-2".to_owned()));
    assert!(seen.insert("message-5".to_owned()));
    assert_eq!(seen.len(), 3);
    assert!(!seen.contains("message-2"));
    assert!(seen.contains("message-3"));
    assert!(seen.contains("message-5"));
}

#[test]
fn live_message_subscription_emits_each_empty_id_without_storing_it() {
    let mut seen = MessageSubscriptionSeenIds::with_limit(1);

    // Both live updates must be emitted; the first empty id must not poison
    // dedupe state for the second. `subscribe_messages` routes its live and
    // recovery paths through this same decision.
    assert!(seen.should_emit(String::new()));
    assert!(seen.should_emit(String::new()));
    assert_eq!(seen.len(), 0);
    assert!(!seen.contains(""));
}

#[test]
fn message_kind_filter_treats_none_and_empty_as_unrestricted() {
    assert!(message_kind_filter_allows(None, 9));
    assert!(message_kind_filter_allows(Some(&[]), 9));
    assert!(message_kind_filter_allows(Some(&[30100]), 30100));
    assert!(!message_kind_filter_allows(Some(&[30100]), 9));
}

/// Two hosted accounts in one group each report a message under the same id,
/// so a feed that took the other account's copy would drop its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn message_subscription_shows_its_own_accounts_copy() {
    let root = tempfile::tempdir().unwrap();
    let (app, account) = relayless_alice(root.path());
    let runtime = app.runtime();
    let mut subscription = runtime
        .subscribe_messages("alice", AppMessageQuery::default())
        .await
        .unwrap();

    for account_id_hex in ["bb".repeat(32), account.account_id_hex.clone()] {
        let received = RuntimeMessageReceived {
            account_id_hex,
            account_label: String::new(),
            message: ReceivedMessage {
                authority: None,
                message_id_hex: "01".repeat(32),
                source_message_id_hex: "02".repeat(32),
                sender: "cc".repeat(32),
                sender_display_name: None,
                group_id: GroupId::new(vec![0xEE; 16]),
                source_epoch: 1,
                retention: None,
                plaintext: "hello".to_owned(),
                kind: cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
                tags: Vec::new(),
                recorded_at: 1,
                received_at: 1,
            },
        };
        runtime
            .events
            .send(MarmotAppEvent::MessageReceived(received))
            .unwrap();
    }

    let shown = timeout(Duration::from_secs(5), subscription.recv())
        .await
        .expect("a message must arrive")
        .expect("subscription must remain open");
    assert_eq!(shown.account_id_hex(), account.account_id_hex);
    runtime.shutdown().await;
}

/// Once the feed ran ahead of a subscriber, it gets the messages that came
/// since it subscribed, also one that was written long before. It gets no
/// earlier message as new, and no history that another device sent meanwhile.
/// There is one thread, so no stream reads an event before all are sent.
#[tokio::test]
async fn a_message_subscription_that_fell_behind_gets_what_came_since_it_opened() {
    let root = tempfile::tempdir().unwrap();
    let (app, account) = relayless_alice(root.path());
    let group_id_hex = "ee".repeat(16);
    let store = |text: &str, written_at: u64| {
        let message = AppMessageProjection {
            authority: None,
            message_id_hex: format!("{written_at:064x}"),
            source_message_id_hex: None,
            direction: "received".into(),
            group_id_hex: group_id_hex.clone(),
            sender: "cc".repeat(32),
            plaintext: text.into(),
            kind: cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
            tags: Vec::new(),
            source_epoch: Some(1),
            retention: None,
            recorded_at: Some(written_at),
            origin_commit_id: None,
            moderation_grant: false,
        };
        app.record_account_app_event_at("alice", &message, 10)
            .unwrap();
    };
    store("earlier", 5);
    let runtime = app.runtime();
    let mut subscriptions = Vec::new();
    for (limit, at_once) in [(Some(0), 0), (Some(1), 1), (None, 1)] {
        let query = AppMessageQuery {
            limit,
            ..AppMessageQuery::default()
        };
        let subscription = runtime.subscribe_messages("alice", query).await.unwrap();
        assert_eq!(subscription.snapshot.len(), at_once);
        subscriptions.push((limit, subscription));
    }

    let from_another_device = storage_sqlite::ImportedAppEvent {
        message_id_hex: format!("{:064x}", 4),
        source_epoch: 1,
        sender: "cc".repeat(32),
        plaintext: "from another device".into(),
        kind: cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
        tags: Vec::new(),
        created_at: 4,
        retention: None,
        moderation_grant: None,
        file_keys: Vec::new(),
    };
    app.app_storage_by_label("alice")
        .unwrap()
        .import_app_events(&group_id_hex, &[7; 32], &[from_another_device], 10)
        .unwrap();
    store("latest", 6);
    store("written long before", 1);
    for _ in 0..=RUNTIME_EVENT_CAPACITY {
        let unrelated = MarmotAppEvent::GroupStateUpdated {
            account_id_hex: account.account_id_hex.clone(),
            account_label: account.label.clone(),
            group_id: GroupId::new(vec![0xEE; 16]),
        };
        runtime.events.send(unrelated).unwrap();
    }

    for (limit, mut subscription) in subscriptions {
        for expected in ["latest", "written long before"] {
            let shown = timeout(Duration::from_secs(5), subscription.recv())
                .await
                .expect("a message must arrive")
                .expect("subscription must remain open");
            assert_eq!(shown.message().plaintext, expected, "limit {limit:?}");
        }
    }
    runtime.shutdown().await;
}

#[test]
fn stamp_published_profile_created_at_replaces_zero_with_now() {
    // FFI-published profiles arrive with created_at == 0; they must be
    // stamped so the cached own-account entry survives a directory refresh
    // that re-fetches a stale pre-edit kind-0 from a lagging relay.
    let mut profile = UserProfileMetadata {
        name: Some("edited".to_owned()),
        created_at: 0,
        ..UserProfileMetadata::default()
    };
    stamp_published_profile_created_at(&mut profile, 1_700_000_000);
    assert_eq!(profile.created_at, 1_700_000_000);
}

#[test]
fn stamp_published_profile_created_at_preserves_existing_stamp() {
    // Callers that already carry a real timestamp (e.g. the default-profile
    // setup path) must not have it clobbered.
    let mut profile = UserProfileMetadata {
        name: Some("preset".to_owned()),
        created_at: 42,
        ..UserProfileMetadata::default()
    };
    stamp_published_profile_created_at(&mut profile, 1_700_000_000);
    assert_eq!(profile.created_at, 42);
}

#[test]
fn merge_user_profile_update_preserves_unknown_kind0_fields() {
    let current = UserProfileMetadata {
        name: Some("old-name".to_owned()),
        display_name: Some("Old Name".to_owned()),
        picture: Some("https://example.test/old.png".to_owned()),
        banner: Some("https://example.test/old-banner.png".to_owned()),
        created_at: 123,
        source_relays: vec!["wss://relay.example".to_owned()],
        extra: std::collections::BTreeMap::from([
            (
                "website".to_owned(),
                serde_json::json!("https://example.test"),
            ),
            ("bot".to_owned(), serde_json::json!(false)),
            (
                "custom".to_owned(),
                serde_json::json!({"source": "other-client"}),
            ),
        ]),
        ..UserProfileMetadata::default()
    };
    let update = UserProfileMetadata {
        name: Some("new-name".to_owned()),
        display_name: Some("New Name".to_owned()),
        about: Some("updated about".to_owned()),
        picture: None,
        banner: None,
        created_at: 0,
        source_relays: Vec::new(),
        ..UserProfileMetadata::default()
    };

    let merged = merge_user_profile_update(current, update);

    assert_eq!(merged.name.as_deref(), Some("new-name"));
    assert_eq!(merged.display_name.as_deref(), Some("New Name"));
    assert_eq!(merged.about.as_deref(), Some("updated about"));
    assert_eq!(merged.picture, None);
    assert_eq!(
        merged.banner.as_deref(),
        Some("https://example.test/old-banner.png")
    );
    assert_eq!(
        merged.extra.get("website"),
        Some(&serde_json::json!("https://example.test"))
    );
    assert_eq!(merged.extra.get("bot"), Some(&serde_json::json!(false)));
    assert_eq!(
        merged.extra.get("custom"),
        Some(&serde_json::json!({"source": "other-client"}))
    );
}

#[test]
fn merge_user_profile_update_replaces_banner_when_present() {
    let current = UserProfileMetadata {
        banner: Some("https://example.test/old-banner.png".to_owned()),
        ..UserProfileMetadata::default()
    };
    let update = UserProfileMetadata {
        banner: Some("https://example.test/new-banner.png".to_owned()),
        ..UserProfileMetadata::default()
    };

    assert_eq!(
        merge_user_profile_update(current, update).banner.as_deref(),
        Some("https://example.test/new-banner.png")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn managed_account_worker_shutdown_aborts_unresponsive_task_after_timeout() {
    struct DropSignal(std::sync::Arc<std::sync::atomic::AtomicBool>);

    impl Drop for DropSignal {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    let (commands, _commands_rx) = crate::runtime::test_worker_channel(1);
    let (shutdown, _shutdown_rx) = oneshot::channel();
    let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let drop_signal = DropSignal(dropped.clone());
    let handle = tokio::spawn(async move {
        let _drop_signal = drop_signal;
        std::future::pending::<()>().await;
    });
    let worker = ManagedAccountWorker {
        ready: true,
        media_admission: std::sync::Arc::new(tokio::sync::Semaphore::new(
            crate::runtime::MEDIA_COMMAND_QUEUE_LIMIT,
        )),
        handle,
        commands,
        shutdown,
        unit: Default::default(),
        read_state: Default::default(),
        relay_checks: tokio::sync::watch::channel(Default::default()).1,
        tasks: Default::default(),
        media_audit: crate::media::audit::MediaAuditSink::disabled(),
    };

    let started = std::time::Instant::now();
    worker
        .shutdown_with_timeout(Duration::from_millis(10))
        .await;

    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn message_subscription_recv_ends_when_runtime_shutdown_begins() {
    let lifecycle = RuntimeLifecycle::new();
    let (updates_tx, updates) = mpsc::channel(1);
    let mut subscription = RuntimeMessagesSubscription {
        policy_storage: storage_sqlite::SqliteAccountStorage::in_memory_for_test().unwrap(),
        snapshot: Vec::new(),
        updates,
        stopping: lifecycle.subscribe_shutdown(),
        _task: None,
    };

    lifecycle.begin_shutdown();

    assert!(subscription.recv().await.is_none());
    drop(updates_tx);
}

fn timeline_test_record(message_id_hex: &str, timeline_at: u64) -> TimelineMessageRecord {
    TimelineMessageRecord {
        client_token: None,
        has_reports: false,
        group_system: None,
        poll: None,
        edit: None,
        message_id_hex: message_id_hex.to_owned(),
        source_message_id_hex: None,
        source_epoch: None,
        retention_seconds: None,
        retention_expires_at: None,
        group_id_hex: "group-1".to_owned(),
        direction: "inbound".to_owned(),
        sender: "sender-1".to_owned(),
        plaintext: message_id_hex.to_owned(),
        kind: 9,
        tags: Vec::new(),
        timeline_at,
        received_at: timeline_at,
        deleted: false,
        deletion_source: Default::default(),
        deleted_by_message_id_hex: None,
        invalidation_status: None,
        recipient_confirmed: false,
        imported_from: None,
        history_import_provenance: None,
        reply_to_message_id_hex: None,
        reply_preview: None,
        thread: None,
        media: None,
        reactions: Default::default(),
        agent_item: None,
        timeline_order_seq: 0,
        lineage_hop_index: 0,
        agent_item_first_event_missing: false,
    }
}

#[test]
fn group_system_projection_advances_the_chat_list_like_a_new_message() {
    let mut record = timeline_test_record("role-change", 10);
    record.kind = cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM;
    record.tags = vec![vec![
        cgka_traits::app_event::GROUP_SYSTEM_TYPE_TAG.to_owned(),
        cgka_traits::app_event::GROUP_SYSTEM_TYPE_ADMIN_ADDED.to_owned(),
    ]];
    let change = TimelineMessageChange::Upsert {
        trigger: crate::TimelineUpdateTrigger::GroupSystem,
        message: Box::new(record),
    };

    assert_eq!(
        ChatListUpdateTrigger::from_timeline_changes(&[change], true),
        ChatListUpdateTrigger::NewLastMessage,
    );
}

#[test]
fn direct_conversation_group_system_projection_does_not_claim_new_chat_list_activity() {
    let mut record = timeline_test_record("role-change", 10);
    record.kind = cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM;
    record.tags = vec![vec![
        cgka_traits::app_event::GROUP_SYSTEM_TYPE_TAG.to_owned(),
        cgka_traits::app_event::GROUP_SYSTEM_TYPE_ADMIN_ADDED.to_owned(),
    ]];
    let change = TimelineMessageChange::Upsert {
        trigger: crate::TimelineUpdateTrigger::GroupSystem,
        message: Box::new(record),
    };

    assert_eq!(
        ChatListUpdateTrigger::from_timeline_changes(&[change], false),
        ChatListUpdateTrigger::SnapshotRefresh,
    );
}

#[test]
fn unrelated_group_system_projection_does_not_claim_new_chat_list_activity() {
    let mut record = timeline_test_record("rename", 10);
    record.kind = cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM;
    record.tags = vec![vec![
        cgka_traits::app_event::GROUP_SYSTEM_TYPE_TAG.to_owned(),
        cgka_traits::app_event::GROUP_SYSTEM_TYPE_GROUP_RENAMED.to_owned(),
    ]];
    let change = TimelineMessageChange::Upsert {
        trigger: crate::TimelineUpdateTrigger::GroupSystem,
        message: Box::new(record),
    };

    assert_eq!(
        ChatListUpdateTrigger::from_timeline_changes(&[change], true),
        ChatListUpdateTrigger::SnapshotRefresh,
    );
}

fn timeline_test_page(
    records: &[(&str, u64)],
    has_more_before: bool,
    has_more_after: bool,
) -> TimelinePage {
    TimelinePage {
        messages: records
            .iter()
            .map(|(id, at)| timeline_test_record(id, *at))
            .collect(),
        has_more_before,
        has_more_after,
    }
}

fn empty_timeline_page() -> TimelinePage {
    TimelinePage {
        messages: Vec::new(),
        has_more_before: false,
        has_more_after: false,
    }
}

#[test]
fn timeline_delta_filters() {
    use super::event_routing::timeline_query_can_apply_projection_delta;

    assert!(timeline_query_can_apply_projection_delta(
        &TimelineMessageQuery::default()
    ));
    assert!(timeline_query_can_apply_projection_delta(
        &TimelineMessageQuery {
            group_id_hex: Some("aa".into()),
            ..Default::default()
        }
    ));
    for filtered in [
        TimelineMessageQuery {
            sender: Some("sender".into()),
            ..Default::default()
        },
        TimelineMessageQuery {
            since: Some(0),
            ..Default::default()
        },
        TimelineMessageQuery {
            until: Some(50),
            ..Default::default()
        },
        TimelineMessageQuery {
            attachment_type: crate::TimelineAttachmentType::Attachment,
            ..Default::default()
        },
        TimelineMessageQuery {
            search_wall_clock: true,
            ..Default::default()
        },
    ] {
        assert!(
            !timeline_query_can_apply_projection_delta(&filtered),
            "{filtered:?}"
        );
    }
}

fn timeline_ids(page: &TimelinePage) -> Vec<String> {
    page.messages
        .iter()
        .map(|message| message.message_id_hex.clone())
        .collect()
}

/// A fake store that hands out canned pages in order and records each query
/// it received, so tests can assert both the merge result and the cursor a
/// pagination/refresh call issued.
#[derive(Clone, Default)]
struct ScriptedTimelineStore {
    responses: Arc<StdMutex<std::collections::VecDeque<Result<TimelinePage, AppError>>>>,
    queries: Arc<StdMutex<Vec<TimelineMessageQuery>>>,
}

impl ScriptedTimelineStore {
    fn new(responses: Vec<TimelinePage>) -> Self {
        Self::new_results(responses.into_iter().map(Ok).collect())
    }

    fn new_results(responses: Vec<Result<TimelinePage, AppError>>) -> Self {
        Self {
            responses: Arc::new(StdMutex::new(responses.into_iter().collect())),
            queries: Arc::new(StdMutex::new(Vec::new())),
        }
    }

    fn query_fn(&self) -> Arc<TimelineQueryFn> {
        let responses = self.responses.clone();
        let queries = self.queries.clone();
        Arc::new(move |query: TimelineMessageQuery| {
            queries.lock().expect("queries lock").push(query);
            responses
                .lock()
                .expect("responses lock")
                .pop_front()
                .expect("scripted timeline store exhausted")
        })
    }

    fn recorded_queries(&self) -> Vec<TimelineMessageQuery> {
        self.queries.lock().expect("queries lock").clone()
    }
}

fn timeline_window(
    store: &ScriptedTimelineStore,
    page: TimelinePage,
    window_limit: usize,
) -> TimelineWindow {
    TimelineWindow {
        query: store.query_fn(),
        base_query: TimelineMessageQuery::default(),
        page,
        window_limit,
        generation: 0,
        revision: Default::default(),
        pruned_upper_bound: None,
    }
}

fn timeline_window_handle(
    store: &ScriptedTimelineStore,
    page: TimelinePage,
    window_limit: usize,
) -> TimelineWindowHandle {
    let storage = storage_sqlite::SqliteAccountStorage::in_memory_for_test().unwrap();
    let context = Arc::new(crate::account_context::AccountContext::default());
    *context.open.storage.lock() = Some(storage.clone());
    TimelineWindowHandle {
        inner: Arc::new(StdMutex::new(timeline_window(store, page, window_limit))),
        source: Arc::new(super::subscriptions::TimelineWindowSource {
            context,
            storage,
            hydrate_preview: Arc::new(|_| {}),
            turn: tokio::sync::RwLock::new(()),
        }),
    }
}

fn timeline_subscription_with(
    store: &ScriptedTimelineStore,
    window: TimelinePage,
    window_limit: usize,
    updates: mpsc::Receiver<TimelineSubscriptionSignal>,
    stopping: watch::Receiver<bool>,
) -> (
    watch::Sender<HashMap<Vec<u8>, u64>>,
    RuntimeTimelineMessagesSubscription,
) {
    let (block_policy, block_changes) = watch::channel(HashMap::new());
    let policy_window_size = window.messages.len().max(1);
    let window = timeline_window_handle(store, window, window_limit);
    let policy_store_epoch = window
        .source
        .storage
        .app_storage()
        .chat_presentation_version()
        .unwrap()
        .store_epoch;
    let revision_changes = window.source.policy().subscribe();
    let subscription = RuntimeTimelineMessagesSubscription {
        policy_window_size,
        window,
        updates,
        stopping,
        block_changes,
        policy_store_epoch,
        read_policy_revision: 0,
        read_revision: Default::default(),
        pending_read: None,
        priority_refresh: None,
        revision_changes,
        published_revision: Default::default(),
        deferred_signal: None,
        closed: false,
        _task: None,
    };
    (block_policy, subscription)
}

#[test]
fn timeline_subscription_receive_timeout() {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum AfterTimeout {
        Deliver,
        Paginate,
        PaginatePolicy,
        Shutdown,
        RemoveAccount,
        BlockSender,
        BlockUnrelatedUser,
        OtherAccountBlock,
        OtherAccountRefresh,
    }

    // Paused Tokio time and one blocking thread make the deadline deterministic.
    tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
        .block_on(async {
            let projection = || {
                TimelineSubscriptionSignal::Projection(Box::new(RuntimeProjectionUpdate {
                    account_id_hex: "alice".into(),
                    account_label: "alice".into(),
                    update: projection_for(vec![timeline_test_record("new", 2)]),
                }))
            };
            for (signal, after_timeout) in [
                (projection(), AfterTimeout::Deliver),
                (TimelineSubscriptionSignal::Refresh, AfterTimeout::Deliver),
                (
                    TimelineSubscriptionSignal::PolicyRefresh,
                    AfterTimeout::Deliver,
                ),
                (TimelineSubscriptionSignal::Refresh, AfterTimeout::Paginate),
                (
                    TimelineSubscriptionSignal::PolicyRefresh,
                    AfterTimeout::PaginatePolicy,
                ),
                (projection(), AfterTimeout::Shutdown),
                (projection(), AfterTimeout::RemoveAccount),
                (projection(), AfterTimeout::BlockSender),
                (projection(), AfterTimeout::BlockUnrelatedUser),
                (projection(), AfterTimeout::OtherAccountBlock),
                (
                    TimelineSubscriptionSignal::Refresh,
                    AfterTimeout::OtherAccountRefresh,
                ),
            ] {
                let lifecycle = RuntimeLifecycle::new();
                let visible = [("old", 1), ("new", 2)];
                let other_account = after_timeout == AfterTimeout::OtherAccountBlock;
                let paginate = matches!(
                    after_timeout,
                    AfterTimeout::Paginate | AfterTimeout::PaginatePolicy
                );
                let mut pages = Vec::new();
                if other_account {
                    pages.push(timeline_test_page(&[("earlier", 0)], false, true));
                }
                let first_refresh = if after_timeout == AfterTimeout::Paginate {
                    &[("new", 2)][..]
                } else {
                    &visible
                };
                pages.push(timeline_test_page(first_refresh, false, false));
                if paginate {
                    pages.push(timeline_test_page(&[("earlier", 0)], false, true));
                    let retry_page = if after_timeout == AfterTimeout::PaginatePolicy {
                        &[("earlier", 0), ("old", 1), ("new", 2)][..]
                    } else {
                        &visible
                    };
                    pages.push(timeline_test_page(retry_page, false, false));
                }
                let store = ScriptedTimelineStore::new(pages);
                let (tx, updates) = mpsc::channel(2);
                tx.send(signal).await.unwrap();
                if after_timeout == AfterTimeout::Paginate {
                    tx.send(projection()).await.unwrap();
                }
                let open_sender = (after_timeout == AfterTimeout::RemoveAccount).then_some(tx);
                let (block_policy, mut subscription) = timeline_subscription_with(
                    &store,
                    timeline_test_page(
                        &[("old", 1)],
                        other_account || paginate || after_timeout == AfterTimeout::RemoveAccount,
                        false,
                    ),
                    TIMELINE_WINDOW_LIMIT,
                    updates,
                    lifecycle.subscribe_shutdown(),
                );
                if after_timeout == AfterTimeout::PaginatePolicy {
                    subscription.policy_window_size = 3;
                }
                // Occupy the only blocking thread so recv() dequeues the
                // signal but cannot finish its storage read before timeout.
                let (release, blocked) = tokio::sync::oneshot::channel::<()>();
                let blocker = tokio::task::spawn_blocking(move || blocked.blocking_recv());
                for _ in 0..2 {
                    let deadline = Duration::from_millis(100);
                    let mut receive = std::pin::pin!(timeout(deadline, subscription.recv()));
                    assert!(futures::poll!(&mut receive).is_pending());
                    tokio::time::advance(deadline * 2).await;
                    assert!(receive.await.is_err());
                }
                assert_eq!(timeline_ids(&subscription.take_snapshot()), ["old"]);
                if after_timeout == AfterTimeout::Shutdown {
                    lifecycle.begin_shutdown();
                    let mut receive = std::pin::pin!(subscription.recv());
                    assert!(matches!(
                        futures::poll!(&mut receive),
                        std::task::Poll::Ready(None)
                    ));
                }

                release.send(()).unwrap();
                blocker.await.unwrap().unwrap();
                match after_timeout {
                    AfterTimeout::Deliver => {
                        subscription.recv().await.expect("update lost at timeout");
                        assert_eq!(timeline_ids(&subscription.take_snapshot()), ["old", "new"]);
                    }
                    AfterTimeout::Paginate | AfterTimeout::PaginatePolicy => {
                        let paginated = subscription.paginate_backwards(1).await.unwrap();
                        assert_eq!(timeline_ids(&paginated), ["earlier", "old"]);
                        let unchanged = subscription.paginate_backwards(0).await.unwrap();
                        assert_eq!(timeline_ids(&unchanged), ["earlier", "old"]);
                        let handle = subscription.window_handle();
                        let (release, blocked) = tokio::sync::oneshot::channel::<()>();
                        let blocker = tokio::task::spawn_blocking(move || blocked.blocking_recv());
                        {
                            let deadline = Duration::from_millis(100);
                            let mut receive = Box::pin(timeout(deadline, subscription.recv()));
                            assert!(futures::poll!(&mut receive).is_pending());
                            let mut paginate = std::pin::pin!(handle.paginate_backwards(0));
                            assert!(futures::poll!(&mut paginate).is_pending());
                            tokio::time::advance(deadline * 2).await;
                            assert!(receive.await.is_err());
                            // Cancelling the receive releases its turn even
                            // while the retained read is still blocked.
                            let std::task::Poll::Ready(Ok(page)) = futures::poll!(&mut paginate)
                            else {
                                panic!("timed-out refresh held pagination's turn");
                            };
                            assert_eq!(timeline_ids(&page), ["earlier", "old"]);
                        }
                        let page = {
                            let mut receive = std::pin::pin!(subscription.recv());
                            assert!(futures::poll!(&mut receive).is_pending());
                            let mut paginate = std::pin::pin!(handle.paginate_backwards(1));
                            assert!(futures::poll!(&mut paginate).is_pending());
                            release.send(()).unwrap();
                            blocker.await.unwrap().unwrap();
                            let Some(RuntimeTimelineMessageUpdate::Page { page }) = receive.await
                            else {
                                panic!("refresh lost at pagination");
                            };
                            assert_eq!(timeline_ids(&paginate.await.unwrap()), timeline_ids(&page));
                            page
                        };
                        let (ids, limit): (&[&str], _) =
                            if after_timeout == AfterTimeout::PaginatePolicy {
                                (&["earlier", "old", "new"], 3)
                            } else {
                                (&["old", "new"], 2)
                            };
                        assert_eq!(timeline_ids(&page).as_slice(), ids);
                        assert_eq!(store.recorded_queries()[2].pagination.limit, Some(limit));
                        if after_timeout == AfterTimeout::Paginate {
                            assert!(matches!(
                                subscription.recv().await,
                                Some(RuntimeTimelineMessageUpdate::Projection(_))
                            ));
                        }
                    }
                    AfterTimeout::BlockSender | AfterTimeout::BlockUnrelatedUser => {
                        // The only blocking thread finishes the pending read
                        // before it can run this queued task.
                        tokio::task::spawn_blocking(|| {}).await.unwrap();
                        let storage = subscription.window.source.storage.app_storage();
                        storage
                            .record_app_event(&storage_sqlite::StoredAppEvent {
                                group_id_hex: "group-1".into(),
                                message_id_hex: "new".into(),
                                source_message_id_hex: None,
                                source_epoch: None,
                                direction: "received".into(),
                                sender: "sender-1".into(),
                                plaintext: "new".into(),
                                kind: 9,
                                tags: Vec::new(),
                                recorded_at: 2,
                                received_at: 2,
                                origin_commit_id: None,
                                moderation_grant: false,
                            })
                            .unwrap();
                        let blocked = if after_timeout == AfterTimeout::BlockSender {
                            "sender-1"
                        } else {
                            "sender-2"
                        };
                        let commit = subscription
                            .window
                            .source
                            .policy()
                            .block_commit
                            .clone()
                            .lock_owned()
                            .await;
                        assert!(
                            storage
                                .adopt_block_list(
                                    &storage_sqlite::StoredBlockList {
                                        event_id: "block".into(),
                                        event_created_at: 3,
                                        ..Default::default()
                                    },
                                    &[(blocked.into(), false)],
                                    3,
                                    "alice",
                                    &MarmotApp::chat_list_mention_classifier("alice"),
                                )
                                .unwrap()
                        );
                        {
                            let deadline = Duration::from_millis(100);
                            let mut receive =
                                std::pin::pin!(timeout(deadline, subscription.recv()));
                            assert!(futures::poll!(&mut receive).is_pending());
                            tokio::time::advance(deadline * 2).await;
                            assert!(receive.await.is_err());
                        }
                        block_policy.send_modify(|revisions| {
                            revisions.insert(subscription.policy_store_epoch.clone(), 1);
                        });
                        drop(commit);
                        assert!(matches!(
                            subscription.recv().await,
                            Some(RuntimeTimelineMessageUpdate::Projection(_))
                        ));
                        let expected: &[&str] = if after_timeout == AfterTimeout::BlockSender {
                            &["old"]
                        } else {
                            &["old", "new"]
                        };
                        assert_eq!(
                            timeline_ids(&subscription.take_snapshot()).as_slice(),
                            expected
                        );
                    }
                    AfterTimeout::Shutdown => {
                        assert_eq!(timeline_ids(&subscription.take_snapshot()), ["old"]);
                    }
                    AfterTimeout::RemoveAccount => {
                        tokio::task::spawn_blocking(|| {}).await.unwrap();
                        let window = subscription.window_handle();
                        let (release, blocked) = tokio::sync::oneshot::channel::<()>();
                        let blocker = tokio::task::spawn_blocking(move || blocked.blocking_recv());
                        let mut paginate = std::pin::pin!(window.paginate_backwards(1));
                        assert!(futures::poll!(&mut paginate).is_pending());
                        *window.source.context.open.storage.lock() = Some(
                            storage_sqlite::SqliteAccountStorage::in_memory_for_test().unwrap(),
                        );
                        release.send(()).unwrap();
                        blocker.await.unwrap().unwrap();
                        assert!(matches!(
                            paginate.await,
                            Err(AppError::Storage(
                                cgka_traits::storage::StorageError::Closed(_)
                            ))
                        ));
                        assert!(matches!(
                            window.paginate_forwards(0).await,
                            Err(AppError::Storage(
                                cgka_traits::storage::StorageError::Closed(_)
                            ))
                        ));
                        assert!(subscription.recv().await.is_none());
                        assert_eq!(timeline_ids(&subscription.take_snapshot()), ["old"]);
                    }
                    AfterTimeout::OtherAccountBlock => {
                        block_policy.send_modify(|revisions| {
                            revisions.insert(vec![0; 16], 1);
                        });
                        subscription.paginate_backwards(1).await.unwrap();
                        assert!(matches!(
                            subscription.recv().await,
                            Some(RuntimeTimelineMessageUpdate::Projection(_))
                        ));
                        assert_eq!(
                            timeline_ids(&subscription.take_snapshot()),
                            ["earlier", "old", "new"]
                        );
                    }
                    AfterTimeout::OtherAccountRefresh => {
                        block_policy.send_modify(|revisions| {
                            revisions.insert(vec![0; 16], 1);
                        });
                        assert!(matches!(
                            subscription.recv().await,
                            Some(RuntimeTimelineMessageUpdate::Page { .. })
                        ));
                        assert_eq!(store.recorded_queries().len(), 1);
                        assert_eq!(timeline_ids(&subscription.take_snapshot()), ["old", "new"]);
                    }
                }
                assert!(subscription.recv().await.is_none());
                if let Some(sender) = open_sender {
                    assert!(sender.is_closed());
                }
            }
        });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeline_subscription_does_not_deliver_a_retained_pruned_row() {
    let root = tempfile::tempdir().unwrap();
    let (app, account) = relayless_alice(root.path());
    let mut state = app.load_state("alice").unwrap();
    for (group, route) in [("aa", 0xaa), ("bb", 0xbb)] {
        state.groups.push(AppGroupRecord::new(
            group.into(),
            crate::groups::AppGroupNostrRoutingComponent::new(cgka_traits::NostrRoutingV1 {
                nostr_group_id: [route; 32],
                relays: vec!["wss://relay.example".into()],
            })
            .unwrap(),
            "Timeline".into(),
            String::new(),
            crate::AppGroupImageInput::default(),
            crate::groups::AppGroupAdminPolicyComponent::new(Vec::new()),
            crate::groups::AppGroupMessageRetentionComponent::disabled(),
        ));
    }
    app.save_state(&state).unwrap();
    let runtime = app.runtime();
    let query = TimelineMessageQuery {
        group_id_hex: Some("aa".into()),
        pagination: storage_sqlite::TimelinePagination {
            limit: Some(2),
            ..Default::default()
        },
        ..Default::default()
    };

    let record_in = |group: &str, id: &str, at, retention| {
        app.record_account_app_event_at(
            "alice",
            &AppMessageProjection {
                authority: None,
                message_id_hex: id.to_owned(),
                source_message_id_hex: None,
                direction: "received".into(),
                group_id_hex: group.to_owned(),
                sender: account.account_id_hex.clone(),
                plaintext: id.to_owned(),
                kind: cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
                tags: if id == "new" {
                    vec![vec!["imeta".into(), "m image/png".into()]]
                } else {
                    Vec::new()
                },
                source_epoch: Some(7),
                retention,
                recorded_at: Some(at),
                origin_commit_id: None,
                moderation_grant: false,
            },
            at,
        )
        .unwrap()
    };
    let record = |id, at, retention| record_in("aa", id, at, retention);
    for group in ["aa", "bb"] {
        record_in(group, "duplicate", 5, None);
    }
    let duplicates = runtime
        .subscribe_timeline_messages(
            "alice",
            TimelineMessageQuery {
                since: Some(5),
                until: Some(6),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    record("first", 7, None);
    record("older", 8, None);
    record("kept", 9, None);
    let mut subscription = runtime
        .subscribe_timeline_messages("alice", query.clone())
        .await
        .unwrap();
    assert_eq!(
        timeline_ids(&subscription.take_snapshot()),
        ["older", "kept"]
    );
    let filtered = runtime
        .subscribe_timeline_messages(
            "alice",
            TimelineMessageQuery {
                sender: Some(account.account_id_hex.clone()),
                ..query.clone()
            },
        )
        .await
        .unwrap();
    let mut expired = record(
        "expired",
        15,
        Some(crate::AppMessageRetentionDecision::new(15, 5)),
    );
    let mut paginated = runtime
        .subscribe_timeline_messages("alice", query)
        .await
        .unwrap();
    assert_eq!(
        timeline_ids(&paginated.take_snapshot()),
        ["kept", "expired"]
    );
    let mut parked = runtime
        .subscribe_timeline_messages("alice", TimelineMessageQuery::default())
        .await
        .unwrap();
    let mut idle_receive = std::pin::pin!(parked.recv());
    assert!(futures::poll!(&mut idle_receive).is_pending());
    assert_eq!(
        app.secure_prune_expired_account_app_events("alice", "aa", 19)
            .unwrap()
            .pruned_messages,
        0
    );
    assert!(futures::poll!(&mut idle_receive).is_pending());
    let mut detached = runtime
        .subscribe_timeline_messages(
            "alice",
            TimelineMessageQuery {
                cursor_group_id: Some("aa".into()),
                pagination: storage_sqlite::TimelinePagination {
                    before: Some(15),
                    before_message_id: Some("expired".into()),
                    before_inclusive: true,
                    limit: Some(2),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(detached.take_snapshot().has_more_after);
    assert_eq!(timeline_ids(&detached.take_snapshot()), ["kept", "expired"]);
    let signal = |update| {
        TimelineSubscriptionSignal::Projection(Box::new(RuntimeProjectionUpdate {
            account_id_hex: account.account_id_hex.clone(),
            account_label: account.label.clone(),
            update,
        }))
    };
    let (late_tx, late_rx) = mpsc::channel(1);
    detached.updates = late_rx;
    late_tx
        .send(signal(record("late", 12, None)))
        .await
        .unwrap();
    let new = record("new", 16, None);
    expired.timeline_messages.extend(new.timeline_messages);
    expired.timeline_changes.extend(new.timeline_changes);
    let (tx, updates) = mpsc::channel(1);
    subscription.updates = updates;
    tx.send(signal(expired)).await.unwrap();
    drop(tx);

    let commit = subscription
        .window
        .source
        .policy()
        .block_commit
        .clone()
        .lock_owned()
        .await;
    let mut receive = Box::pin(subscription.recv());
    assert!(futures::poll!(&mut receive).is_pending());
    drop(receive);
    let pruned = app
        .secure_prune_expired_account_app_events("alice", "aa", 20)
        .unwrap();
    assert_eq!(pruned.pruned_messages, 1);
    drop(commit);
    let Some(RuntimeTimelineMessageUpdate::Page { page }) = idle_receive.await else {
        panic!("a committed prune must wake a parked receiver");
    };
    assert!(!timeline_ids(&page).contains(&"expired".into()));

    let window = paginated.window_handle();
    let real_query = window.inner.lock().unwrap().query.clone();
    let (started, query_started) = tokio::sync::oneshot::channel();
    let (release, query_release) = tokio::sync::oneshot::channel::<()>();
    let barrier = StdMutex::new(Some((started, query_release)));
    window.inner.lock().unwrap().query = Arc::new(move |query| {
        if let Some((started, release)) = barrier.lock().unwrap().take() {
            started.send(()).unwrap();
            release.blocking_recv().unwrap();
        }
        real_query(query)
    });
    let page_task = tokio::spawn(async move { window.paginate_backwards(1).await });
    query_started.await.unwrap();
    page_task.abort();
    assert!(page_task.await.unwrap_err().is_cancelled());
    release.send(()).unwrap();
    let Some(RuntimeTimelineMessageUpdate::Page { page }) = paginated.recv().await else {
        panic!("cancelled pagination must not consume the host's repair");
    };
    assert_eq!(timeline_ids(&page), ["kept"]);

    let Some(RuntimeTimelineMessageUpdate::Page { page }) = detached.recv().await else {
        panic!("repair must remove the pruned cursor without re-anchoring");
    };
    assert_eq!(timeline_ids(&page), ["kept"]);
    assert!(page.has_more_after);
    assert_eq!(
        timeline_ids(&detached.paginate_backwards(1).await.unwrap()),
        ["older", "kept"]
    );
    assert!(matches!(
        detached.recv().await,
        Some(RuntimeTimelineMessageUpdate::Projection(_))
    ));
    assert_eq!(
        timeline_ids(&detached.take_snapshot()),
        ["older", "kept", "late"]
    );
    late_tx
        .send(TimelineSubscriptionSignal::PolicyRefresh)
        .await
        .unwrap();
    let Some(RuntimeTimelineMessageUpdate::Page { page }) = detached.recv().await else {
        panic!("a policy refresh must preserve the detached viewport");
    };
    assert!(page.has_more_after);
    assert_eq!(timeline_ids(&page), ["older", "kept", "late"]);
    assert_eq!(
        timeline_ids(&filtered.paginate_backwards(1).await.unwrap()),
        ["first", "older", "kept"]
    );
    let mut groups: Vec<_> = duplicates
        .paginate_backwards(1)
        .await
        .unwrap()
        .messages
        .into_iter()
        .map(|row| row.group_id_hex)
        .collect();
    groups.sort_unstable();
    assert_eq!(groups, ["aa", "bb"]);

    let Some(RuntimeTimelineMessageUpdate::Page { page }) = subscription.recv().await else {
        panic!("a retained delta must not reintroduce pruned data");
    };
    assert_eq!(timeline_ids(&page), ["older", "kept"]);
    let Some(RuntimeTimelineMessageUpdate::Projection(delta)) = subscription.recv().await else {
        panic!("the repair must preserve the queued delta");
    };
    assert_eq!(
        delta
            .update
            .timeline_messages
            .iter()
            .map(|row| row.message_id_hex.as_str())
            .collect::<Vec<_>>(),
        ["new"]
    );
    let preview = delta.update.chat_list_row.unwrap().last_message.unwrap();
    assert_eq!(preview.attachment_count, 1);
    assert!(preview.attachment_kind.is_some());
    assert_eq!(
        timeline_ids(&subscription.take_snapshot()),
        ["older", "kept", "new"]
    );
    assert_eq!(
        timeline_ids(&paginated.paginate_backwards(1).await.unwrap()),
        ["older", "kept"]
    );

    let loaded = subscription.take_snapshot().messages.pop().unwrap();
    let (block_tx, block_updates) = mpsc::channel(1);
    subscription.updates = block_updates;
    block_tx
        .send(signal(AppProjectionUpdate {
            group_id_hex: "aa".into(),
            ..projection_for(vec![loaded])
        }))
        .await
        .unwrap();
    let blocked = app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .adopt_block_list(
            &storage_sqlite::StoredBlockList {
                event_id: "block-after-prune".into(),
                event_created_at: 21,
                ..Default::default()
            },
            &[(account.account_id_hex.clone(), false)],
            21,
            &account.account_id_hex,
            &|_, _| false,
        )
        .unwrap();
    assert!(blocked);
    let Some(RuntimeTimelineMessageUpdate::Page { page }) = subscription.recv().await else {
        panic!("a newly blocked loaded row needs a replacement page before replay");
    };
    assert!(page.messages.is_empty());
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeline_subscription_closes_when_lineage_refresh_fails() {
    let store = ScriptedTimelineStore::new_results(vec![Err(AppError::Storage(
        cgka_traits::storage::StorageError::Busy("test read failure".into()),
    ))]);
    let lifecycle = RuntimeLifecycle::new();
    let (tx, rx) = mpsc::channel(2);
    let (_block_policy, mut subscription) = timeline_subscription_with(
        &store,
        timeline_test_page(&[("old", 1)], false, false),
        TIMELINE_WINDOW_LIMIT,
        rx,
        lifecycle.subscribe_shutdown(),
    );
    subscription
        .window
        .inner
        .lock()
        .unwrap()
        .base_query
        .group_id_hex = Some("bb".into());
    tx.send(TimelineSubscriptionSignal::Refresh).await.unwrap();
    tx.send(TimelineSubscriptionSignal::Projection(Box::new(
        RuntimeProjectionUpdate {
            account_id_hex: "alice".into(),
            account_label: "alice".into(),
            update: AppProjectionUpdate {
                group_id_hex: "bb".into(),
                ..projection_for(vec![timeline_test_record("new", 2)])
            },
        },
    )))
    .await
    .unwrap();
    assert!(subscription.recv().await.is_none());
    assert!(tx.is_closed());
    assert!(subscription.recv().await.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeline_subscription_rehydrates_queued_projections_after_lineage_remap() {
    let store = ScriptedTimelineStore::new(vec![
        timeline_test_page(&[("head-1", 20), ("head-2", 30)], true, false),
        timeline_test_page(&[("older", 5)], false, true),
    ]);
    let lifecycle = RuntimeLifecycle::new();
    let (tx, rx) = mpsc::channel(2);
    let (_block_policy, mut subscription) = timeline_subscription_with(
        &store,
        timeline_test_page(&[("predecessor", 1)], false, false),
        2,
        rx,
        lifecycle.subscribe_shutdown(),
    );
    subscription
        .window
        .inner
        .lock()
        .unwrap()
        .base_query
        .group_id_hex = Some("AA".into());
    let storage = subscription.window.source.storage.app_storage();
    storage
        .record_app_event(&storage_sqlite::StoredAppEvent {
            group_id_hex: "aa".into(),
            message_id_hex: "fresh".into(),
            source_message_id_hex: None,
            source_epoch: None,
            direction: "received".into(),
            sender: "sender".into(),
            plaintext: "durable text".into(),
            kind: cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
            tags: Vec::new(),
            recorded_at: 15,
            received_at: 15,
            origin_commit_id: None,
            moderation_grant: false,
        })
        .unwrap();
    let mut queued = timeline_test_record("fresh", 15);
    queued.group_id_hex = "aa".into();
    queued.lineage_hop_index = 1;
    queued.plaintext = "old contents".into();
    tx.send(TimelineSubscriptionSignal::Projection(Box::new(
        RuntimeProjectionUpdate {
            account_id_hex: "alice".into(),
            account_label: "alice".into(),
            update: AppProjectionUpdate {
                group_id_hex: "aa".into(),
                ..projection_for(vec![queued])
            },
        },
    )))
    .await
    .unwrap();
    drop(tx);
    let commit = subscription
        .window
        .source
        .policy()
        .block_commit
        .clone()
        .lock_owned()
        .await;
    let mut receive = Box::pin(subscription.recv());
    assert!(futures::poll!(&mut receive).is_pending());
    drop(receive);
    let policy = subscription.window.source.policy();
    policy.commit_timeline_change(|| {
        policy
            .revision
            .send_modify(|revision| revision.lineage += 1)
    });
    drop(commit);
    let Some(RuntimeTimelineMessageUpdate::Page { page }) = subscription.recv().await else {
        panic!("a remapped lineage needs a fresh page");
    };
    assert_eq!(timeline_ids(&page), ["head-1", "head-2"]);
    let page = subscription.paginate_backwards(1).await.unwrap();
    assert!(page.has_more_after);
    let Some(RuntimeTimelineMessageUpdate::Projection(delta)) = subscription.recv().await else {
        panic!("a queued projection should use the current row without re-anchoring");
    };
    assert_eq!(delta.update.timeline_messages[0].plaintext, "durable text");
    assert_eq!(delta.update.timeline_messages[0].lineage_hop_index, 0);
    let page = subscription.take_snapshot();
    assert!(page.has_more_after);
    assert_eq!(timeline_ids(&page), ["fresh", "head-1"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeline_subscription_recv_ends_when_runtime_shutdown_begins() {
    let lifecycle = RuntimeLifecycle::new();
    let store = ScriptedTimelineStore::default();
    let (updates_tx, updates) = mpsc::channel(1);
    let (_block_policy, mut subscription) = timeline_subscription_with(
        &store,
        empty_timeline_page(),
        TIMELINE_WINDOW_LIMIT,
        updates,
        lifecycle.subscribe_shutdown(),
    );

    lifecycle.begin_shutdown();

    assert!(subscription.recv().await.is_none());
    drop(updates_tx);
}

#[test]
fn timeline_subscription_take_snapshot_retains_window_for_pagination() {
    let lifecycle = RuntimeLifecycle::new();
    let store = ScriptedTimelineStore::default();
    let (_updates_tx, updates) = mpsc::channel(1);
    let (_block_policy, subscription) = timeline_subscription_with(
        &store,
        timeline_test_page(&[("message-1", 1)], true, false),
        TIMELINE_WINDOW_LIMIT,
        updates,
        lifecycle.subscribe_shutdown(),
    );

    let snapshot = subscription.take_snapshot();

    assert_eq!(snapshot.messages.len(), 1);
    assert!(snapshot.has_more_before);
    // The window is retained (cloned, not drained) so pagination can extend
    // it; a second read returns the same window.
    let again = subscription.take_snapshot();
    assert_eq!(timeline_ids(&again), vec!["message-1".to_owned()]);
    assert!(again.has_more_before);
}

#[test]
fn merge_timeline_window_orders_epoch_boundaries_canonically() {
    let mut system_seven = timeline_test_record("system-7", 900);
    system_seven.source_epoch = Some(7);
    system_seven.kind = 1210;
    let mut message_seven = timeline_test_record("message-7", 200);
    message_seven.source_epoch = Some(7);
    let mut system_eight = timeline_test_record("system-8", 901);
    system_eight.source_epoch = Some(8);
    system_eight.kind = 1210;
    let mut message_eight = timeline_test_record("message-8", 150);
    message_eight.source_epoch = Some(8);
    let mut window = TimelinePage {
        messages: vec![message_eight, system_seven],
        has_more_before: false,
        has_more_after: false,
    };
    let incoming = TimelinePage {
        messages: vec![system_eight, message_seven],
        has_more_before: false,
        has_more_after: false,
    };

    merge_timeline_window_with_order(
        &mut window,
        incoming,
        TimelineWindowEdge::Newer,
        300,
        TimelineOrder::GroupCanonical,
    );

    assert_eq!(
        timeline_ids(&window),
        ["system-7", "message-7", "system-8", "message-8"]
    );
}

#[test]
fn merge_timeline_window_newer_caps_by_dropping_oldest() {
    let mut window = timeline_test_page(&[("a", 10), ("b", 20)], true, true);
    let newer = timeline_test_page(&[("c", 30), ("d", 40)], true, false);

    merge_timeline_window_with_order(
        &mut window,
        newer,
        TimelineWindowEdge::Newer,
        3,
        TimelineOrder::GroupCanonical,
    );

    assert_eq!(timeline_ids(&window), vec!["b", "c", "d"]);
    assert!(window.has_more_before);
    // The store reported the head was reached.
    assert!(!window.has_more_after);
}

#[test]
fn merge_timeline_window_dedupes_overlap() {
    let mut window = timeline_test_page(&[("b", 20), ("c", 30)], true, false);
    let older = timeline_test_page(&[("a", 10), ("b", 20)], false, true);

    merge_timeline_window_with_order(
        &mut window,
        older,
        TimelineWindowEdge::Older,
        300,
        TimelineOrder::GroupCanonical,
    );

    assert_eq!(timeline_ids(&window), vec!["a", "b", "c"]);
}

fn projection_for(messages: Vec<TimelineMessageRecord>) -> AppProjectionUpdate {
    AppProjectionUpdate {
        group_id_hex: "group-1".to_owned(),
        timeline_messages: messages,
        timeline_changes: Vec::new(),
        chat_list_row: None,
        chat_list_trigger: Default::default(),
    }
}

#[test]
fn apply_projection_suppresses_new_head_message_when_detached() {
    let mut window = timeline_test_page(&[("a", 10), ("b", 20)], true, true);
    let update = projection_for(vec![timeline_test_record("c", 30)]);

    apply_projection_to_window(&mut window, &update, 300, TimelineOrder::GroupCanonical);

    // Detached window stays put; the new head message is dropped.
    assert_eq!(timeline_ids(&window), vec!["a", "b"]);
    assert!(window.has_more_after);
}

#[test]
fn apply_projection_applies_in_window_edit_when_detached() {
    let mut window = timeline_test_page(&[("a", 10), ("b", 20)], true, true);
    let mut edited = timeline_test_record("b", 20);
    edited.plaintext = "edited".to_owned();
    let update = projection_for(vec![edited]);

    apply_projection_to_window(&mut window, &update, 300, TimelineOrder::GroupCanonical);

    assert_eq!(timeline_ids(&window), vec!["a", "b"]);
    assert_eq!(window.messages[1].plaintext, "edited");
}

#[test]
fn apply_projection_suppresses_same_second_head_when_detached() {
    // Newest is ("b", 20); a brand-new message shares the second but sorts
    // after it by id. Timestamp-only comparison would admit it; canonical
    // `(timeline_at, message_id_hex)` comparison correctly suppresses it.
    let mut window = timeline_test_page(&[("a", 10), ("b", 20)], true, true);
    let update = projection_for(vec![timeline_test_record("c", 20)]);

    apply_projection_to_window(&mut window, &update, 300, TimelineOrder::GroupCanonical);

    assert_eq!(timeline_ids(&window), vec!["a", "b"]);
    assert!(window.has_more_after);
}

#[test]
fn apply_projection_applies_same_second_in_range_message_when_detached() {
    // Newest is ("c", 20); a same-second message that sorts *before* it is
    // genuinely inside the window and must be applied.
    let mut window = timeline_test_page(&[("a", 10), ("c", 20)], true, true);
    let update = projection_for(vec![timeline_test_record("b", 20)]);

    apply_projection_to_window(&mut window, &update, 300, TimelineOrder::GroupCanonical);

    assert_eq!(timeline_ids(&window), vec!["a", "b", "c"]);
}

#[test]
fn apply_projection_suppresses_new_message_when_detached_window_empty() {
    // An emptied detached window (every row removed) has nothing in range, so
    // a head message must be suppressed rather than absorbed.
    let mut window = timeline_test_page(&[], true, true);
    let update = projection_for(vec![timeline_test_record("a", 10)]);

    apply_projection_to_window(&mut window, &update, 300, TimelineOrder::GroupCanonical);

    assert!(window.messages.is_empty());
    assert!(window.has_more_after);
}

#[test]
fn apply_projection_removes_message() {
    let mut window = timeline_test_page(&[("a", 10), ("b", 20)], false, false);
    let update = AppProjectionUpdate {
        group_id_hex: "group-1".to_owned(),
        timeline_messages: Vec::new(),
        timeline_changes: vec![TimelineMessageChange::Remove {
            message_id_hex: "a".to_owned(),
            reason: crate::TimelineRemoveReason::Invalidated,
        }],
        chat_list_row: None,
        chat_list_trigger: Default::default(),
    };

    apply_projection_to_window(&mut window, &update, 300, TimelineOrder::GroupCanonical);

    assert_eq!(timeline_ids(&window), vec!["b"]);
}

#[test]
fn apply_projection_caps_anchored_window_by_dropping_oldest() {
    let mut window = timeline_test_page(&[("a", 10), ("b", 20), ("c", 30)], false, false);
    let update = projection_for(vec![timeline_test_record("d", 40)]);

    apply_projection_to_window(&mut window, &update, 3, TimelineOrder::GroupCanonical);

    assert_eq!(timeline_ids(&window), vec!["b", "c", "d"]);
    assert!(window.has_more_before);
    assert!(!window.has_more_after);
}

#[test]
fn apply_projection_preserves_wall_clock_order_for_global_windows() {
    let mut older_epoch = timeline_test_record("older-epoch", 200);
    older_epoch.source_epoch = Some(7);
    let mut newer_epoch = timeline_test_record("newer-epoch", 100);
    newer_epoch.source_epoch = Some(8);
    let mut window = TimelinePage {
        messages: vec![older_epoch, newer_epoch],
        has_more_before: false,
        has_more_after: false,
    };

    apply_projection_to_window(
        &mut window,
        &projection_for(Vec::new()),
        300,
        TimelineOrder::WallClock,
    );

    assert_eq!(timeline_ids(&window), ["newer-epoch", "older-epoch"]);
}

#[test]
fn timeline_legacy_group_ties() {
    for (existing, incoming) in [("aa", "bb"), ("bb", "aa")] {
        let mut loaded = timeline_test_record("shared", 20);
        loaded.group_id_hex = existing.into();
        let mut tied = loaded.clone();
        tied.group_id_hex = incoming.into();
        let mut window = TimelinePage {
            messages: vec![loaded],
            has_more_before: true,
            has_more_after: true,
        };
        apply_projection_to_window(
            &mut window,
            &projection_for(vec![tied]),
            3,
            TimelineOrder::WallClock,
        );
        assert_eq!(
            window
                .messages
                .iter()
                .map(|row| row.group_id_hex.as_str())
                .collect::<Vec<_>>(),
            [existing, incoming],
        );
    }
}

#[test]
fn apply_projection_scopes_global_window_changes_by_group() {
    let mut group_a = timeline_test_record("shared-id", 10);
    group_a.group_id_hex = "group-a".to_owned();
    let mut group_b = timeline_test_record("shared-id", 20);
    group_b.group_id_hex = "group-b".to_owned();
    let mut window = TimelinePage {
        messages: vec![group_a, group_b],
        has_more_before: false,
        has_more_after: false,
    };

    let mut edited_group_a = timeline_test_record("shared-id", 30);
    edited_group_a.group_id_hex = "group-a".to_owned();
    edited_group_a.plaintext = "edited group A".to_owned();
    let edit = AppProjectionUpdate {
        group_id_hex: "group-a".to_owned(),
        timeline_messages: Vec::new(),
        timeline_changes: vec![TimelineMessageChange::Upsert {
            trigger: crate::TimelineUpdateTrigger::MessageEditedOrReprojected,
            message: Box::new(edited_group_a),
        }],
        chat_list_row: None,
        chat_list_trigger: Default::default(),
    };

    apply_projection_to_window(&mut window, &edit, 300, TimelineOrder::WallClock);

    assert_eq!(window.messages.len(), 2);
    assert_eq!(
        window
            .messages
            .iter()
            .find(|message| message.group_id_hex == "group-a")
            .expect("group A row")
            .plaintext,
        "edited group A"
    );
    assert_eq!(
        window
            .messages
            .iter()
            .find(|message| message.group_id_hex == "group-b")
            .expect("group B row")
            .plaintext,
        "shared-id"
    );

    let remove = AppProjectionUpdate {
        group_id_hex: "group-a".to_owned(),
        timeline_messages: Vec::new(),
        timeline_changes: vec![TimelineMessageChange::Remove {
            message_id_hex: "shared-id".to_owned(),
            reason: crate::TimelineRemoveReason::Invalidated,
        }],
        chat_list_row: None,
        chat_list_trigger: Default::default(),
    };

    apply_projection_to_window(&mut window, &remove, 300, TimelineOrder::WallClock);

    assert_eq!(window.messages.len(), 1);
    assert_eq!(window.messages[0].group_id_hex, "group-b");
    assert_eq!(window.messages[0].message_id_hex, "shared-id");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paginate_backwards_extends_window_and_clears_more_before() {
    let store = ScriptedTimelineStore::new(vec![timeline_test_page(
        &[("a", 10), ("b", 20)],
        false,
        true,
    )]);
    let handle = timeline_window_handle(
        &store,
        timeline_test_page(&[("c", 30), ("d", 40)], true, false),
        300,
    );

    let page = handle.paginate_backwards(2).await.expect("paginate");

    assert_eq!(timeline_ids(&page), vec!["a", "b", "c", "d"]);
    assert!(!page.has_more_before);
    assert!(!page.has_more_after);
    // The cursor was anchored at the previous oldest message.
    let queries = store.recorded_queries();
    assert_eq!(queries.len(), 1);
    assert_eq!(queries[0].pagination.before, Some(30));
    assert_eq!(
        queries[0].pagination.before_message_id.as_deref(),
        Some("c")
    );
    assert_eq!(queries[0].pagination.limit, Some(2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeline_tied_group_window() {
    let mut group_a = timeline_test_record("shared", 20);
    group_a.group_id_hex = "aa".into();
    let mut group_b = group_a.clone();
    group_b.group_id_hex = "bb".into();
    let mut group_c = group_a.clone();
    group_c.group_id_hex = "cc".into();
    let store = ScriptedTimelineStore::new(vec![
        TimelinePage {
            messages: vec![group_a.clone()],
            has_more_before: false,
            has_more_after: true,
        },
        TimelinePage {
            messages: vec![group_c.clone(), group_b.clone()],
            has_more_before: true,
            has_more_after: false,
        },
    ]);
    let handle = timeline_window_handle(
        &store,
        TimelinePage {
            messages: vec![group_b.clone()],
            has_more_before: true,
            has_more_after: true,
        },
        3,
    );
    handle.inner.lock().unwrap().base_query.search_wall_clock = true;
    handle.paginate_backwards(1).await.unwrap();
    let page = handle.paginate_forwards(1).await.unwrap();
    assert_eq!(
        page.messages
            .iter()
            .map(|row| row.group_id_hex.as_str())
            .collect::<Vec<_>>(),
        ["aa", "bb", "cc"]
    );
    let queries = store.recorded_queries();
    assert_eq!(queries[0].cursor_group_id.as_deref(), Some("bb"));
    assert_eq!(queries[1].cursor_group_id.as_deref(), Some("bb"));

    let mut detached = timeline_test_page(&[], true, true);
    detached.messages.push(group_b);
    let mut window = timeline_window(&ScriptedTimelineStore::default(), detached, 3);
    window.base_query.search_wall_clock = true;
    let refresh = window.refresh_query();
    assert_eq!(refresh.cursor_group_id.as_deref(), Some("bb"));
    assert_eq!(
        refresh.pagination.before_message_id.as_deref(),
        Some("shared")
    );
    assert!(refresh.pagination.before_inclusive);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeline_search_window() {
    let root = tempfile::tempdir().unwrap();
    let (app, account, _client, group) =
        scripted_group(root.path(), "wss://test.example", "search").await;
    let group_hex = hex::encode(group.as_slice());
    let storage = app.account_storage("alice").unwrap().app_storage();
    let sender = "ee".repeat(32);
    let event = |at: u64| storage_sqlite::StoredAppEvent {
        group_id_hex: group_hex.clone(),
        message_id_hex: format!("{at:064x}"),
        source_message_id_hex: None,
        source_epoch: Some(100 - at),
        direction: "received".into(),
        sender: sender.clone(),
        plaintext: "needle".into(),
        kind: 9,
        tags: vec![vec!["imeta".into(), "m image/png".into()]],
        recorded_at: at,
        received_at: at,
        origin_commit_id: None,
        moderation_grant: false,
    };
    for at in [10, 20, 30, 40] {
        storage.record_app_event(&event(at)).unwrap();
    }
    for mut excluded in [event(5), event(55), event(46), event(47), event(48)] {
        match excluded.recorded_at {
            46 => excluded.sender = "dd".repeat(32),
            47 => excluded.tags.clear(),
            48 => excluded.plaintext = "other".into(),
            _ => {}
        }
        storage.record_app_event(&excluded).unwrap();
    }
    let runtime = app.runtime();
    let mut subscription = runtime
        .subscribe_timeline_messages(
            "alice",
            TimelineMessageQuery {
                group_id_hex: Some(group_hex.clone()),
                search: Some("needle".into()),
                sender: Some(sender.clone()),
                since: Some(10),
                until: Some(50),
                attachment_type: crate::TimelineAttachmentType::Attachment,
                search_wall_clock: true,
                cursor_group_id: Some(group_hex.clone()),
                pagination: storage_sqlite::TimelinePagination {
                    before: Some(40),
                    before_message_id: Some(format!("{:064x}", 40)),
                    limit: Some(1),
                    ..Default::default()
                },
            },
        )
        .await
        .unwrap();
    assert_eq!(subscription.take_snapshot().messages[0].timeline_at, 30);
    let older = subscription.paginate_backwards(10).await.unwrap();
    assert_eq!(
        older
            .messages
            .iter()
            .map(|row| row.timeline_at)
            .collect::<Vec<_>>(),
        [10, 20, 30]
    );
    let newer = subscription.paginate_forwards(10).await.unwrap();
    assert_eq!(
        newer
            .messages
            .iter()
            .map(|row| row.timeline_at)
            .collect::<Vec<_>>(),
        [10, 20, 30, 40]
    );

    let update = app
        .app_projection_update("alice", storage.record_app_event(&event(45)).unwrap())
        .unwrap();
    runtime
        .events
        .send(MarmotAppEvent::ProjectionUpdated(RuntimeProjectionUpdate {
            account_id_hex: account.account_id_hex,
            account_label: account.label,
            update,
        }))
        .unwrap();
    let update = timeout(Duration::from_secs(5), subscription.recv())
        .await
        .unwrap()
        .unwrap();
    let RuntimeTimelineMessageUpdate::Page { page } = update else {
        panic!("filtered search must refresh rather than apply a projection delta");
    };
    assert_eq!(
        page.messages
            .iter()
            .map(|row| row.timeline_at)
            .collect::<Vec<_>>(),
        [20, 30, 40, 45]
    );
    assert!(page.has_more_before);
    assert!(!page.has_more_after);
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paginate_backwards_is_noop_without_more_before() {
    // Empty response queue: a store call would panic, proving none is made.
    let store = ScriptedTimelineStore::new(Vec::new());
    let handle =
        timeline_window_handle(&store, timeline_test_page(&[("a", 10)], false, false), 300);

    let page = handle.paginate_backwards(10).await.expect("paginate");

    assert_eq!(timeline_ids(&page), vec!["a"]);
    assert!(store.recorded_queries().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paginate_forwards_reaching_head_reanchors() {
    let store = ScriptedTimelineStore::new(vec![timeline_test_page(
        &[("c", 30), ("d", 40)],
        true,
        false,
    )]);
    let handle = timeline_window_handle(
        &store,
        timeline_test_page(&[("a", 10), ("b", 20)], true, true),
        300,
    );

    let page = handle.paginate_forwards(2).await.expect("paginate");

    assert_eq!(timeline_ids(&page), vec!["a", "b", "c", "d"]);
    assert!(page.has_more_before);
    // Head reached: the window is now anchored again.
    assert!(!page.has_more_after);
    let queries = store.recorded_queries();
    assert_eq!(queries[0].pagination.after, Some(20));
    assert_eq!(queries[0].pagination.after_message_id.as_deref(), Some("b"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paginate_backwards_caps_window_and_opens_head_gap() {
    // A small window cap forces trimming the newest rows when older history
    // is loaded, opening a gap to the head (has_more_after).
    let store = ScriptedTimelineStore::new(vec![timeline_test_page(
        &[("a", 10), ("b", 20)],
        true,
        true,
    )]);
    let handle = timeline_window_handle(
        &store,
        timeline_test_page(&[("c", 30), ("d", 40)], true, false),
        3,
    );

    let page = handle.paginate_backwards(2).await.expect("paginate");

    assert_eq!(timeline_ids(&page), vec!["a", "b", "c"]);
    assert!(page.has_more_before);
    assert!(page.has_more_after);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paginate_does_not_block_on_a_parked_receiver() {
    // Regression for the FFI-equivalent contention: a subscription parked in
    // recv() (no live updates) must not block pagination through the handle.
    let lifecycle = RuntimeLifecycle::new();
    let store = ScriptedTimelineStore::new(vec![timeline_test_page(
        &[("a", 10), ("b", 20)],
        false,
        true,
    )]);
    let (tx, updates) = mpsc::channel(1);
    let (_block_policy, mut subscription) = timeline_subscription_with(
        &store,
        timeline_test_page(&[("c", 30), ("d", 40)], true, false),
        300,
        updates,
        lifecycle.subscribe_shutdown(),
    );
    let handle = subscription.window_handle();

    // recv() parks (no signal queued); pagination through the cloned handle
    // proceeds without waiting for a live update.
    let mut recv = std::pin::pin!(subscription.recv());
    assert!(futures::poll!(&mut recv).is_pending());
    let page = tokio::time::timeout(Duration::from_secs(2), handle.paginate_backwards(2))
        .await
        .expect("pagination must not block on the parked receiver")
        .expect("paginate");
    assert_eq!(timeline_ids(&page), vec!["a", "b", "c", "d"]);

    drop(tx);
    assert!(recv.await.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recv_projection_applies_to_window() {
    let lifecycle = RuntimeLifecycle::new();
    let store = ScriptedTimelineStore::default();
    let (tx, updates) = mpsc::channel(1);
    let (_block_policy, mut subscription) = timeline_subscription_with(
        &store,
        timeline_test_page(&[("a", 10)], false, false),
        300,
        updates,
        lifecycle.subscribe_shutdown(),
    );
    tx.send(TimelineSubscriptionSignal::Projection(Box::new(
        RuntimeProjectionUpdate {
            account_id_hex: "account".to_owned(),
            account_label: "label".to_owned(),
            update: projection_for(vec![timeline_test_record("b", 20)]),
        },
    )))
    .await
    .expect("send projection");

    let update = subscription.recv().await.expect("recv");

    assert!(matches!(
        update,
        RuntimeTimelineMessageUpdate::Projection(_)
    ));
    let snapshot = subscription.take_snapshot();
    assert_eq!(timeline_ids(&snapshot), vec!["a", "b"]);
    assert!(!snapshot.has_more_after);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recv_refresh_rematerializes_anchored_head() {
    let lifecycle = RuntimeLifecycle::new();
    let store = ScriptedTimelineStore::new(vec![timeline_test_page(
        &[("a", 10), ("b", 20)],
        true,
        false,
    )]);
    let (tx, updates) = mpsc::channel(1);
    let (_block_policy, mut subscription) = timeline_subscription_with(
        &store,
        timeline_test_page(&[("a", 10)], false, false),
        300,
        updates,
        lifecycle.subscribe_shutdown(),
    );
    tx.send(TimelineSubscriptionSignal::Refresh)
        .await
        .expect("send refresh");

    let update = subscription.recv().await.expect("recv");

    match update {
        RuntimeTimelineMessageUpdate::Page { page } => {
            assert_eq!(timeline_ids(&page), vec!["a", "b"]);
        }
        other => panic!("expected refreshed page, got {other:?}"),
    }
    // Anchored refresh queries the head (no cursor).
    let queries = store.recorded_queries();
    assert_eq!(queries.len(), 1);
    assert_eq!(queries[0].pagination.before, None);
    assert_eq!(queries[0].pagination.after, None);
    assert_eq!(queries[0].pagination.limit, Some(1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recv_refresh_detached_issues_inclusive_upper_cursor() {
    let lifecycle = RuntimeLifecycle::new();
    // The store itself excludes newer same-second rows via the inclusive
    // bound (covered by storage-sqlite's
    // `before_inclusive_cursor_keeps_window_rows_over_newer_same_second_rows`);
    // here we assert the runtime issues that inclusive cursor and installs
    // the returned page verbatim (no post-fetch trimming).
    let refreshed = timeline_test_page(&[("replacement", 15), ("b", 20)], true, true);
    let store = ScriptedTimelineStore::new(vec![refreshed.clone()]);
    let (tx, updates) = mpsc::channel(1);
    let (_block_policy, mut subscription) = timeline_subscription_with(
        &store,
        timeline_test_page(&[("a", 10), ("b", 20)], true, true),
        300,
        updates,
        lifecycle.subscribe_shutdown(),
    );
    tx.send(TimelineSubscriptionSignal::Refresh)
        .await
        .expect("send refresh");

    let update = subscription.recv().await.expect("recv");

    match update {
        RuntimeTimelineMessageUpdate::Page { page } => {
            assert_eq!(page, refreshed);
            assert_eq!(subscription.take_snapshot(), refreshed);
        }
        other => panic!("expected refreshed page, got {other:?}"),
    }
    let queries = store.recorded_queries();
    assert_eq!(queries[0].pagination.before, Some(20));
    assert_eq!(
        queries[0].pagination.before_message_id.as_deref(),
        Some("b")
    );
    assert!(queries[0].pagination.before_inclusive);
    assert_eq!(queries[0].pagination.limit, Some(2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pagination_refreshes_head_when_canonical_cursor_was_pruned() {
    let store = ScriptedTimelineStore::new_results(vec![
        Err(AppError::Storage(
            cgka_traits::storage::StorageError::TimelineCursorExpired,
        )),
        Ok(timeline_test_page(&[("x", 40), ("y", 50)], true, false)),
    ]);
    let mut handle = timeline_window_handle(
        &store,
        timeline_test_page(&[("a", 10), ("b", 20)], true, true),
        300,
    );
    Arc::get_mut(&mut handle.inner)
        .expect("exclusive window")
        .get_mut()
        .expect("window lock")
        .base_query
        .group_id_hex = Some("group-a".to_owned());

    let page = handle
        .paginate_backwards(2)
        .await
        .expect("expired cursor refreshes the window");

    assert_eq!(timeline_ids(&page), vec!["x", "y"]);
    let queries = store.recorded_queries();
    assert_eq!(queries.len(), 2);
    assert_eq!(queries[0].group_id_hex.as_deref(), Some("group-a"));
    assert_eq!(queries[0].pagination.before, Some(10));
    assert_eq!(
        queries[0].pagination.before_message_id.as_deref(),
        Some("a")
    );
    assert_eq!(queries[1].group_id_hex.as_deref(), Some("group-a"));
    assert_eq!(queries[1].pagination.before, None);
    assert_eq!(queries[1].pagination.after, None);
    assert_eq!(queries[1].pagination.limit, Some(2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refresh_install_is_dropped_when_window_paginated_during_query() {
    // Deterministic model of the P1(b) race: a refresh captures the window
    // generation before its store read; a pagination completes during that
    // read (bumping the generation); installing the now-stale refresh must
    // be a no-op so the paginated expansion is preserved.
    let store = ScriptedTimelineStore::new(vec![timeline_test_page(
        &[("a", 10), ("b", 20)],
        false,
        true,
    )]);
    let handle = timeline_window_handle(
        &store,
        timeline_test_page(&[("c", 30), ("d", 40)], true, false),
        300,
    );

    // recv() captures the refresh request (a generation snapshot) before
    // awaiting the store.
    let (_query_fn, _query, _head_query, generation, _, _) = handle.refresh_request();

    // A concurrent pagination lands while the refresh query is "in flight".
    let paginated = handle.paginate_backwards(2).await.expect("paginate");
    assert_eq!(timeline_ids(&paginated), vec!["a", "b", "c", "d"]);

    // Installing the stale refresh is rejected; the paginated window stands.
    let installed = handle.install_refresh(
        timeline_test_page(&[("c", 30), ("d", 40)], true, false),
        generation,
        Default::default(),
    );
    assert!(installed.is_none());
    assert_eq!(timeline_ids(&handle.snapshot()), vec!["a", "b", "c", "d"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chat_list_remove_update_is_sent_once_for_visible_rows() {
    let (updates_tx, mut updates_rx) = mpsc::channel(1);
    let visible_row = chat_list_test_row("group", "visible");
    let mut row_fingerprints = HashMap::from([(
        visible_row.group_id_hex.clone(),
        chat_list_row_fingerprint(&visible_row),
    )]);

    assert!(
        send_chat_list_remove_update(
            &updates_tx,
            &mut row_fingerprints,
            ChatListUpdateTrigger::Removed,
            "group",
        )
        .await
    );
    assert_eq!(
        updates_rx.recv().await,
        Some(RuntimeChatListUpdate::RemoveRow {
            trigger: ChatListUpdateTrigger::Removed,
            group_id_hex: "group".to_owned()
        })
    );

    assert!(
        send_chat_list_remove_update(
            &updates_tx,
            &mut row_fingerprints,
            ChatListUpdateTrigger::Removed,
            "group",
        )
        .await
    );
    assert!(updates_rx.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chat_list_snapshot_reconciliation_updates_changed_rows_and_removes_missing_rows() {
    let (updates_tx, mut updates_rx) = mpsc::channel(2);
    let initial_row = chat_list_test_row("group", "before");
    let removed_row = chat_list_test_row("removed", "gone");
    let mut row_fingerprints = HashMap::from([
        (
            initial_row.group_id_hex.clone(),
            chat_list_row_fingerprint(&initial_row),
        ),
        (
            removed_row.group_id_hex.clone(),
            chat_list_row_fingerprint(&removed_row),
        ),
    ]);

    assert!(
        reconcile_chat_list_snapshot(
            &updates_tx,
            &mut row_fingerprints,
            ChatListUpdateTrigger::SnapshotRefresh,
            vec![chat_list_test_row("group", "after")],
        )
        .await
    );

    assert!(matches!(
        updates_rx.recv().await,
        Some(RuntimeChatListUpdate::RemoveRow {
            trigger: ChatListUpdateTrigger::SnapshotRefresh,
            group_id_hex,
        }) if group_id_hex == "removed"
    ));
    assert!(matches!(
        updates_rx.recv().await,
        Some(RuntimeChatListUpdate::Row {
            trigger: ChatListUpdateTrigger::SnapshotRefresh,
            row,
        }) if row.group_id_hex == "group" && row.title == "after"
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pin_order_changes_are_sent_as_one_atomic_snapshot() {
    let (updates_tx, mut updates_rx) = mpsc::channel(1);
    let stale = chat_list_test_row("stale", "old");
    let mut row_fingerprints = HashMap::from([(
        stale.group_id_hex.clone(),
        chat_list_row_fingerprint(&stale),
    )]);
    let mut first = chat_list_test_row("first", "First");
    first.pinned = true;
    first.pinned_position = Some(0);
    let mut second = chat_list_test_row("second", "Second");
    second.pinned = true;
    second.pinned_position = Some(1);

    assert!(
        send_atomic_chat_list_snapshot(
            &updates_tx,
            &mut row_fingerprints,
            ChatListUpdateTrigger::PinOrderChanged,
            vec![first.clone(), second.clone()],
        )
        .await
    );
    assert_eq!(
        updates_rx.recv().await,
        Some(RuntimeChatListUpdate::Snapshot {
            trigger: ChatListUpdateTrigger::PinOrderChanged,
            rows: vec![first.clone(), second.clone()],
        })
    );
    assert_eq!(row_fingerprints.len(), 2);
    assert_eq!(
        row_fingerprints.get("first"),
        Some(&chat_list_row_fingerprint(&first))
    );
    assert_eq!(
        row_fingerprints.get("second"),
        Some(&chat_list_row_fingerprint(&second))
    );
}

#[test]
fn chat_list_fingerprint_preserves_serialized_deduplication_semantics() {
    let base = chat_list_test_row("group", "title");
    let mut refreshed = base.clone();
    refreshed.updated_at = base.updated_at.saturating_add(1);
    assert_eq!(
        chat_list_row_fingerprint(&base),
        chat_list_row_fingerprint(&refreshed),
        "projection maintenance timestamps must not wake chat-list subscribers"
    );

    let mut internal_media_changed = base.clone();
    internal_media_changed.last_message = Some(crate::ChatListMessagePreview {
        retention_seconds: None,
        retention_expires_at: None,
        group_system: None,
        message_id_hex: "message".to_owned(),
        sender: "sender".to_owned(),
        sender_display_name: None,
        plaintext: "hello".to_owned(),
        tags: Vec::new(),
        kind: 9,
        timeline_at: 1,
        deleted: false,
        deletion_source: Default::default(),
        attachment_kind: None,
        attachment_count: 0,
        delivery_state: crate::ChatListMessageDeliveryState::NotApplicable,
        media_json: None,
    });
    let internal_media_baseline = internal_media_changed.clone();
    internal_media_changed
        .last_message
        .as_mut()
        .expect("test row has a last message")
        .media_json = Some("internal".to_owned());
    assert_eq!(
        chat_list_row_fingerprint(&internal_media_baseline),
        chat_list_row_fingerprint(&internal_media_changed),
        "internal non-serialized media must not wake chat-list subscribers"
    );

    let mut manual = base.clone();
    manual.manually_marked_unread = true;
    manual.has_unread = true;
    assert_ne!(
        chat_list_row_fingerprint(&base),
        chat_list_row_fingerprint(&manual)
    );
    let mut pinned = base.clone();
    pinned.pinned = true;
    pinned.pinned_position = Some(0);
    assert_ne!(
        chat_list_row_fingerprint(&base),
        chat_list_row_fingerprint(&pinned)
    );
    let mut disbanding = base.clone();
    disbanding.disbanding = true;
    assert_ne!(
        chat_list_row_fingerprint(&base),
        chat_list_row_fingerprint(&disbanding),
        "pending disband must wake chat-list subscribers so hosts can hide the composer"
    );
}

#[test]
fn chat_list_expiry_tracking_includes_new_interaction_state() {
    let base = chat_list_test_row("group", "title");

    let mut timed = base.clone();
    timed.muted = true;
    timed.muted_until_ms = Some(1_700_000_000_000);
    let expiries = chat_list_mute_expiries(&[timed]);
    assert_eq!(expiries.get("group"), Some(&1_700_000_000_000));

    let mut indefinite = base;
    indefinite.muted = true;
    assert!(chat_list_mute_expiries(&[indefinite]).is_empty());
}

fn chat_list_test_row(group_id_hex: &str, title: &str) -> ChatListRow {
    ChatListRow {
        group_id_hex: group_id_hex.to_owned(),
        pinned: false,
        pinned_position: None,
        archived: false,
        pending_confirmation: false,
        disbanding: false,
        disband_request: None,
        title: title.to_owned(),
        group_name: title.to_owned(),
        avatar_url: None,
        avatar: None,
        last_message: None,
        unread_count: 0,
        has_unread: false,
        manually_marked_unread: false,
        unread_mention_count: 0,
        has_unread_mention: false,
        first_unread_message_id_hex: None,
        last_read_message_id_hex: None,
        last_read_timeline_at: None,
        conversation_created_at: 0,
        activity_sort_at: 0,
        updated_at: 0,
        self_membership: crate::SelfMembership::Member,
        conversation_kind: crate::ChatConversationKind::Unknown,
        lifecycle_state: cgka_traits::GroupLifecycleState::Stable,
        muted: false,
        muted_until_ms: None,
        leave_requested_at_ms: None,
        leave_blocked: false,
    }
}

fn message_record(message_id_hex: &str, group_id_hex: &str, kind: u64) -> AppMessageRecord {
    AppMessageRecord {
        authority: None,
        message_id_hex: message_id_hex.to_owned(),
        direction: "received".to_owned(),
        group_id_hex: group_id_hex.to_owned(),
        sender: "ab".repeat(32),
        plaintext: "hello".to_owned(),
        kind,
        tags: Vec::new(),
        source_epoch: Some(7),
        retention: None,
        recorded_at: 11,
        received_at: 12,
        insert_order: 0,
        invalidated: false,
        moderation_grant: false,
    }
}

#[test]
fn recovery_record_maps_chat_message_to_message_update() {
    let group_id_hex = "cd".repeat(32);
    let record = message_record(&"11".repeat(32), &group_id_hex, 9);
    let mut display_names = HashMap::new();
    display_names.insert("ab".repeat(32), "Alice".to_owned());

    let update = received_message_update_from_record(
        "ac".repeat(32).as_str(),
        "alice",
        record,
        &display_names,
    )
    .expect("update");

    let RuntimeMessageUpdate::Message(received) = update;
    assert_eq!(received.account_id_hex, "ac".repeat(32));
    assert_eq!(received.account_label, "alice");
    assert_eq!(received.message.message_id_hex, "11".repeat(32));
    assert_eq!(
        received.message.sender_display_name.as_deref(),
        Some("Alice")
    );
    assert_eq!(received.message.source_epoch, 7);
    assert_eq!(
        hex::encode(received.message.group_id.as_slice()),
        group_id_hex
    );
}

#[test]
fn recovery_record_drops_undecodable_group_id() {
    let record = message_record(&"33".repeat(32), "not-hex", 9);
    let update = received_message_update_from_record(
        "ac".repeat(32).as_str(),
        "alice",
        record,
        &HashMap::new(),
    );
    assert!(update.is_none());
}

#[test]
fn messages_recovery_query_drops_initial_replay_limit() {
    // Regression for mdk#180 follow-up: the caller's `limit` is an
    // initial-replay cap (latest N rows). Reusing it on lag recovery would
    // reload only the latest N stored rows, so a limited subscriber could
    // still permanently lose messages between the last delivered id and
    // that latest row after broadcast lag. Recovery must drop the limit and
    // lean on `seen_message_ids` to dedupe.
    let group_id_hex = "cd".repeat(32);
    let query = AppMessageQuery {
        group_id_hex: Some(group_id_hex.clone()),
        kinds: None,
        limit: Some(1),
    };
    let recovery = messages_recovery_query(&query);
    assert_eq!(
        recovery.limit, None,
        "lag recovery must not inherit the initial replay limit"
    );
    assert_eq!(
        recovery.group_id_hex,
        Some(group_id_hex),
        "lag recovery must keep the caller's group filter"
    );
}

#[test]
fn messages_recovery_query_preserves_absent_group_filter() {
    // An all-groups subscription (group_id_hex == None) must recover across
    // all groups, still without a limit.
    let query = AppMessageQuery {
        group_id_hex: None,
        kinds: None,
        limit: Some(10),
    };
    let recovery = messages_recovery_query(&query);
    assert_eq!(recovery.group_id_hex, None);
    assert_eq!(recovery.limit, None);
}

#[test]
fn lifecycle_refuses_account_open_after_shutdown_begins() {
    let lifecycle = RuntimeLifecycle::new();

    lifecycle.begin_shutdown();

    assert!(matches!(
        lifecycle.begin_account_open("alice"),
        Err(AppError::RuntimeStopping)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn member_key_package_prewarm_refuses_work_after_shutdown_begins() {
    let directory = tempfile::tempdir().unwrap();
    let account = AccountHome::open(directory.path())
        .create_account("alice")
        .unwrap();
    let runtime = MarmotAppRuntime::new(MarmotApp::with_relay(
        directory.path(),
        "wss://relay.example",
    ));
    runtime.shared.lifecycle().begin_shutdown();

    assert!(matches!(
        runtime
            .prewarm_group_member_key_packages(&account.label, &[])
            .await,
        Err(AppError::RuntimeStopping)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lifecycle_waits_for_account_opens_to_drain() {
    let lifecycle = RuntimeLifecycle::new();
    let permit = lifecycle
        .begin_account_open("alice")
        .expect("account open should start before shutdown");

    let mut waiter =
        std::pin::pin!(lifecycle.wait_for_account_opens_to_drain(Duration::from_secs(1)));
    assert!(futures::poll!(&mut waiter).is_pending());
    drop(permit);
    assert!(waiter.await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_manager_shutdown_drains_worker_inserted_by_in_flight_catch_up() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = MarmotAppRuntime::new(MarmotApp::with_relay(dir.path(), "wss://relay.example"));
    let manager = runtime.accounts.clone();
    let release_insertion = Arc::new(Notify::new());
    let release_for_catch_up = release_insertion.clone();
    let (catch_up_waiting_tx, catch_up_waiting_rx) = oneshot::channel();
    let workers = manager.workers.clone();
    let (worker_exited_tx, worker_exited_rx) = oneshot::channel();

    let catch_up = tokio::spawn(async move {
        let insertion_released = release_for_catch_up.notified();
        tokio::pin!(insertion_released);
        insertion_released.as_mut().enable();
        let _ = catch_up_waiting_tx.send(());
        insertion_released.await;
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let (commands, _command_rx) = crate::runtime::test_worker_channel(1);
        let handle = tokio::spawn(async move {
            let _ = shutdown_rx.await;
            let _ = worker_exited_tx.send(());
        });
        workers.lock().await.insert(
            "replacement".to_owned(),
            ManagedAccountWorker {
                ready: true,
                media_admission: std::sync::Arc::new(tokio::sync::Semaphore::new(
                    crate::runtime::MEDIA_COMMAND_QUEUE_LIMIT,
                )),
                handle,
                commands,
                shutdown: shutdown_tx,
                unit: Default::default(),
                read_state: Default::default(),
                relay_checks: tokio::sync::watch::channel(Default::default()).1,
                tasks: Default::default(),
                media_audit: crate::media::audit::MediaAuditSink::disabled(),
            },
        );
    });
    manager
        .invite_catch_up_tasks
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .handles
        .push(catch_up);
    catch_up_waiting_rx
        .await
        .expect("catch-up should register its release waiter");

    let shutdown_manager = manager.clone();
    let shutdown = tokio::spawn(async move {
        shutdown_manager.shutdown().await;
    });
    loop {
        let accepting = manager
            .invite_catch_up_tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .accepting;
        if !accepting {
            break;
        }
        tokio::task::yield_now().await;
    }
    release_insertion.notify_waiters();

    shutdown.await.expect("manager shutdown should complete");
    worker_exited_rx
        .await
        .expect("replacement worker should be shut down");
    assert!(manager.workers.lock().await.is_empty());
}

#[test]
fn invite_catch_up_is_not_spawned_after_shutdown_stops_accepting_tasks() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = MarmotAppRuntime::new(MarmotApp::with_relay(dir.path(), "wss://relay.example"));
    let manager = runtime.accounts.clone();
    manager
        .invite_catch_up_tasks
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .accepting = false;

    let (command, _receiver) = crate::runtime::test_worker_channel(1);
    manager.spawn_invite_catch_up(command);

    assert!(
        manager
            .invite_catch_up_tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .handles
            .is_empty()
    );
}

/// A group speaks for who you know only while you are actually in it. Each
/// state here excludes membership for a different reason, and getting any of
/// them wrong leaks the wrong people into search: an unaccepted invite is not
/// a relationship yet, a group you left has stopped being one, and a frozen
/// group cannot answer for its membership at all.
mod co_member_eligibility {
    use super::*;
    use crate::groups::{AppGroupAdminPolicyComponent, AppGroupMessageRetentionComponent};
    use crate::{AppGroupImageInput, SelfMembership};

    fn group() -> AppGroupRecord {
        AppGroupRecord::new(
            hex::encode([1u8; 16]),
            crate::groups::AppGroupNostrRoutingComponent::new(cgka_traits::NostrRoutingV1 {
                nostr_group_id: [2u8; 32],
                relays: vec!["wss://relay.example".to_owned()],
            })
            .expect("routing component"),
            "group".to_owned(),
            String::new(),
            AppGroupImageInput::default(),
            AppGroupAdminPolicyComponent::new(Vec::new()),
            AppGroupMessageRetentionComponent::disabled(),
        )
    }

    #[test]
    fn an_active_membership_contributes() {
        assert!(group_contributes_co_members(&group()));
    }

    #[test]
    fn an_archived_group_still_contributes() {
        // Archival is a presentation choice, not a change in who you know.
        let mut archived = group();
        archived.archived = true;
        assert!(group_contributes_co_members(&archived));
    }

    #[test]
    fn an_unaccepted_invite_contributes_nobody() {
        let mut pending = group();
        pending.pending_confirmation = true;
        assert!(!group_contributes_co_members(&pending));
    }

    #[test]
    fn a_departed_group_contributes_nobody() {
        for membership in [SelfMembership::Left, SelfMembership::Removed] {
            let mut departed = group();
            departed.self_membership = membership;
            assert!(!group_contributes_co_members(&departed));
        }
    }

    #[test]
    fn a_frozen_group_contributes_nobody() {
        let mut frozen = group();
        frozen.unrecoverable = true;
        assert!(!group_contributes_co_members(&frozen));
    }
}

#[test]
fn account_setup_request_debug_redacts_import_nsec() {
    let request = AccountSetupRequest {
        import_nsec: Some(Zeroizing::new(
            "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99".to_owned(),
        )),
        ..AccountSetupRequest::default()
    };
    let debug = format!("{request:?}");
    assert!(!debug.contains("nsec1j4"));
    assert!(debug.contains("redacted"));
}

#[test]
fn account_setup_request_debug_redacts_nsec_shaped_identity() {
    let nsec = "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99";
    let request = AccountSetupRequest {
        identity: Some(nsec.to_owned()),
        ..AccountSetupRequest::default()
    };
    let debug = format!("{request:?}");
    assert!(!debug.contains("nsec1j4"));
    assert!(debug.contains("redacted"));
}

#[test]
fn account_setup_request_rejects_and_redacts_uppercase_nsec_identity() {
    let nsec = "NSEC1J4C6269Y9W0Q2ER2XJW8SV2EHYRTFXQ3JWGDLXJ6QFN8Z4GJSQ5QFVFK99";
    let request = AccountSetupRequest {
        identity: Some(nsec.to_owned()),
        ..AccountSetupRequest::default()
    };

    let debug = format!("{request:?}");
    assert!(!debug.contains("NSEC1J4"));
    assert!(debug.contains("redacted"));
    let err = validate_account_setup_request(&request, AccountSetupOperation::CreateOrImport)
        .expect_err("uppercase nsec-shaped identity must be rejected");
    assert!(matches!(err, AppError::UnexpectedPrivateKey));
}

#[test]
fn account_setup_validation_reports_identity_key_mismatch_without_leaking_secrets() {
    use nostr::prelude::ToBech32;
    let keys = nostr::prelude::Keys::generate();
    let other = nostr::prelude::Keys::generate();
    let request = AccountSetupRequest {
        identity: Some(keys.public_key().to_bech32().unwrap()),
        import_nsec: Some(Zeroizing::new(other.secret_key().to_bech32().unwrap())),
        ..AccountSetupRequest::default()
    };
    let err = validate_account_setup_request(&request, AccountSetupOperation::CreateOrImport)
        .expect_err("mismatched keys");
    assert!(matches!(err, AppError::IdentityKeyMismatch));
    let debug = format!("{err:?}");
    assert!(!debug.contains("nsec"));
}

#[test]
fn account_setup_validation_rejects_nsec_in_identity_field() {
    let request = AccountSetupRequest {
        identity: Some(
            "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99".to_owned(),
        ),
        ..AccountSetupRequest::default()
    };
    let err = validate_account_setup_request(&request, AccountSetupOperation::CreateOrImport)
        .expect_err("nsec-shaped identity must be rejected");
    assert!(matches!(err, AppError::UnexpectedPrivateKey));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_setup_rejects_conflicting_identity_and_import_nsec_before_mutation() {
    use nostr::prelude::ToBech32;
    let dir = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
    let runtime = MarmotAppRuntime::new(app.clone());
    let keys = nostr::prelude::Keys::generate();
    let other = nostr::prelude::Keys::generate();
    let request = AccountSetupRequest {
        identity: Some(keys.public_key().to_bech32().unwrap()),
        import_nsec: Some(Zeroizing::new(other.secret_key().to_bech32().unwrap())),
        ..AccountSetupRequest::default()
    };
    let err = runtime
        .create_or_import_account(request)
        .await
        .expect_err("mismatched identity and import_nsec must be rejected");
    assert!(matches!(err, AppError::IdentityKeyMismatch));
    assert!(
        app.account_home().accounts().unwrap().is_empty(),
        "validation must run before account creation or import"
    );
}

#[test]
fn account_setup_validation_accepts_matching_identity_and_import_nsec() {
    use nostr::prelude::ToBech32;
    let keys = nostr::prelude::Keys::generate();
    let request = AccountSetupRequest {
        identity: Some(keys.public_key().to_bech32().unwrap()),
        import_nsec: Some(Zeroizing::new(keys.secret_key().to_bech32().unwrap())),
        ..AccountSetupRequest::default()
    };
    validate_account_setup_request(&request, AccountSetupOperation::CreateOrImport)
        .expect("matching keys");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_setup_login_rejects_import_nsec_sidecar() {
    use nostr::prelude::ToBech32;
    let dir = tempfile::tempdir().unwrap();
    let runtime = MarmotAppRuntime::new(MarmotApp::with_relay(dir.path(), "wss://relay.example"));
    let keys = nostr::prelude::Keys::generate();
    let request = AccountSetupRequest {
        import_nsec: Some(Zeroizing::new(keys.secret_key().to_bech32().unwrap())),
        ..AccountSetupRequest::default()
    };
    let err = runtime
        .login(keys.public_key().to_bech32().unwrap(), request)
        .await
        .expect_err("login must not accept import_nsec");
    assert!(matches!(err, AppError::UnexpectedPrivateKey));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_setup_login_rejects_nsec_shaped_identity_argument() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = MarmotAppRuntime::new(MarmotApp::with_relay(dir.path(), "wss://relay.example"));
    let err = runtime
        .login(
            "NSEC1J4C6269Y9W0Q2ER2XJW8SV2EHYRTFXQ3JWGDLXJ6QFN8Z4GJSQ5QFVFK99",
            AccountSetupRequest::default(),
        )
        .await
        .expect_err("login must reject nsec-shaped identity");
    assert!(matches!(err, AppError::UnexpectedPrivateKey));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_setup_create_identity_rejects_import_nsec_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = MarmotAppRuntime::new(MarmotApp::with_relay(dir.path(), "wss://relay.example"));
    let request = AccountSetupRequest {
        import_nsec: Some(Zeroizing::new(
            "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99".to_owned(),
        )),
        ..AccountSetupRequest::default()
    };
    let err = runtime
        .create_identity(request)
        .await
        .expect_err("create_identity must not accept import_nsec");
    assert!(matches!(err, AppError::UnexpectedPrivateKey));
}

/// Deadline for a real account open (SQLCipher key derivation and migrations)
/// to reach or finish. Debug CI runners already spend over four seconds there,
/// so this bounds a hang rather than timing the open.
const ACCOUNT_OPEN_TEST_DEADLINE: Duration = Duration::from_secs(30);

/// Hold the account's next open once its session open has returned.
fn install_local_open_gate(
    app: &MarmotApp,
    account_ref: &str,
) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
    install_local_open_gate_at(app, account_ref, AccountStartupStage::SessionOpen)
}

/// Hold the account's next open inside `stage`.
fn install_local_open_gate_at(
    app: &MarmotApp,
    account_ref: &str,
    stage: AccountStartupStage,
) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
    let (reached_tx, reached_rx) = std::sync::mpsc::channel();
    let (proceed_tx, proceed_rx) = std::sync::mpsc::channel();
    app.install_local_open_gate(account_ref, stage, reached_tx, proceed_rx)
        .expect("install local-open gate");
    (reached_rx, proceed_tx)
}

async fn wait_for_test_signal(receiver: std::sync::mpsc::Receiver<()>, signal: &'static str) {
    tokio::task::spawn_blocking(move || {
        receiver
            .recv_timeout(ACCOUNT_OPEN_TEST_DEADLINE)
            .unwrap_or_else(|err| panic!("timed out waiting for {signal}: {err}"));
    })
    .await
    .expect("test signal waiter");
}

async fn open_runtime_local_test_client(
    app: &MarmotApp,
    runtime: &MarmotAppRuntime,
    account_ref: &str,
) -> crate::AppClient {
    let shared = runtime.shared_services();
    app.runtime_local_client(
        account_ref,
        shared.relay_plane(),
        shared.lifecycle(),
        None,
        None,
    )
    .await
    .expect("open local test client")
}

/// Running sessions follow the stored audit-log switch, whatever order the
/// applies of overlapping `set_audit_log_settings` calls reach them in. A
/// cancelled call keeps running, so an older enable can land after a newer
/// disable; it must not turn recording back on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_recording_follows_the_stored_switch_when_applies_land_out_of_order() {
    use marmot_forensics::ForensicRecorder as _;

    let dir = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relays(dir.path(), vec![]);
    app.account_home().create_account("alice").unwrap();
    let runtime = app.runtime();
    let manager = runtime.accounts();
    manager.worker_commands("alice").await.unwrap();
    let recording = || {
        app.audit_recorder_slot("alice")
            .lock()
            .unwrap()
            .as_ref()
            .and_then(marmot_forensics::WeakRecorder::upgrade)
            .is_some_and(|recorder| recorder.is_enabled())
    };

    runtime
        .set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .await
        .unwrap();
    assert!(recording());
    // The newer disable is stored; the older enable's apply arrives after it.
    app.set_audit_log_settings(crate::AuditLogSettings { enabled: false })
        .unwrap();
    manager.apply_audit_recording_to_workers().await;
    assert!(
        !recording(),
        "a late enable reopened the recorder after a disable"
    );
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_startup_is_reaped() {
    let dir = tempfile::tempdir().unwrap();
    let (app, account) = relayless_alice(dir.path());
    let runtime = app.runtime();
    let manager = runtime.accounts();
    let (reached, proceed) = install_local_open_gate(&app, "alice");
    let starting = manager.clone();
    let reconcile = tokio::spawn(async move { starting.reconcile().await });
    wait_for_test_signal(reached, "account open before cancellation").await;
    reconcile.abort();
    assert!(reconcile.await.unwrap_err().is_cancelled());
    let old_commands = {
        let workers = manager.workers.lock().await;
        let worker = workers.get(&account.account_id_hex).unwrap();
        assert!(!worker.ready);
        worker.commands.clone()
    };

    let retrying = manager.clone();
    let lookup = tokio::spawn(async move { retrying.worker_commands("alice").await });
    // Wait until the requested lookup holds `worker_transactions` and blocks on
    // its old session guard.
    timeout(Duration::from_secs(5), async {
        while !lookup.is_finished() && manager.worker_transactions.try_lock().is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("requested lookup enters reconcile");
    let premature = lookup.is_finished();
    proceed.send(()).unwrap();
    assert!(!premature);
    let commands = timeout(Duration::from_secs(10), lookup)
        .await
        .expect("replacement opens after the old session releases")
        .expect("lookup task")
        .expect("first requested lookup succeeds");
    assert!(!commands.same_channel(&old_commands));
    assert!(manager.workers.lock().await[&account.account_id_hex].ready);
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finished_worker_is_replaced_on_first_requested_lookup() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = MarmotApp::with_relays(dir.path(), vec![]);
    let account = app.account_home().create_account("alice").expect("account");
    let runtime = app.runtime();
    let manager = runtime.accounts();
    let handle = tokio::spawn(async {});
    timeout(Duration::from_secs(2), async {
        while !handle.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("stand-in worker finishes");
    let (shutdown, _shutdown_rx) = oneshot::channel();
    let (old_commands, _old_receiver) = crate::runtime::test_worker_channel(1);
    manager.workers.lock().await.insert(
        account.account_id_hex.clone(),
        ManagedAccountWorker {
            ready: true,
            handle,
            commands: old_commands.clone(),
            media_admission: Arc::new(Semaphore::new(MEDIA_COMMAND_QUEUE_LIMIT)),
            shutdown,
            unit: Default::default(),
            read_state: Default::default(),
            relay_checks: tokio::sync::watch::channel(Default::default()).1,
            tasks: Default::default(),
            media_audit: crate::media::audit::MediaAuditSink::disabled(),
        },
    );

    let replacement = timeout(ACCOUNT_OPEN_TEST_DEADLINE, manager.worker_commands("alice"))
        .await
        .expect("lookup completes")
        .expect("finished worker is replaced on first lookup");
    assert!(!replacement.same_channel(&old_commands));
    assert!(manager.workers.lock().await[&account.account_id_hex].ready);
    runtime.shutdown().await;
}

async fn ready_worker_commands(manager: &AccountManager, id: &str) -> WorkerCommands {
    let workers = manager.workers.lock().await;
    let worker = &workers[id];
    assert!(worker.ready);
    assert!(!worker.handle.is_finished());
    assert!(!worker.commands.is_closed());
    worker.commands.clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finished_worker_is_replaced_on_first_batch_reconcile() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = MarmotApp::with_relays(dir.path(), vec![]);
    let account = app.account_home().create_account("alice").expect("account");
    let runtime = app.runtime();
    let manager = runtime.accounts();
    let handle = tokio::spawn(async {});
    timeout(Duration::from_secs(2), async {
        while !handle.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("stand-in worker finishes");
    let (shutdown, _shutdown_rx) = oneshot::channel();
    let (old_commands, _old_receiver) = crate::runtime::test_worker_channel(1);
    manager.workers.lock().await.insert(
        account.account_id_hex.clone(),
        ManagedAccountWorker {
            ready: true,
            handle,
            commands: old_commands.clone(),
            media_admission: Arc::new(Semaphore::new(MEDIA_COMMAND_QUEUE_LIMIT)),
            shutdown,
            unit: Default::default(),
            read_state: Default::default(),
            relay_checks: tokio::sync::watch::channel(Default::default()).1,
            tasks: Default::default(),
            media_audit: crate::media::audit::MediaAuditSink::disabled(),
        },
    );

    timeout(ACCOUNT_OPEN_TEST_DEADLINE, runtime.reconcile_accounts())
        .await
        .expect("batch reconcile completes")
        .expect("finished worker is replaced in the same batch");
    let replacement = ready_worker_commands(&manager, &account.account_id_hex).await;
    assert!(!replacement.same_channel(&old_commands));
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconcile_failure_waits_for_sibling_and_preserves_its_session() {
    let dir = tempfile::tempdir().expect("tempdir");
    marmot_account::AccountHome::open(dir.path())
        .create_account("alice")
        .expect("create alice");
    let bob = marmot_account::AccountHome::open(dir.path())
        .create_account("bob")
        .expect("create bob");
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
    let runtime = MarmotAppRuntime::new(app.clone());
    let alice_client = open_runtime_local_test_client(&app, &runtime, "alice").await;
    let (alice_reached, alice_proceed) = install_local_open_gate(&app, "alice");
    let (bob_reached, bob_proceed) = install_local_open_gate(&app, "bob");

    let reconcile_runtime = runtime.clone();
    let reconcile = tokio::spawn(async move { reconcile_runtime.reconcile_accounts().await });
    let ((), ()) = tokio::join!(
        wait_for_test_signal(alice_reached, "alice open result"),
        wait_for_test_signal(bob_reached, "bob open result"),
    );
    let bob_commands = runtime.accounts.workers.lock().await[&bob.account_id_hex]
        .commands
        .clone();

    alice_proceed.send(()).expect("release alice open result");
    timeout(Duration::from_secs(5), async {
        loop {
            if runtime.app_performance_snapshot().account_open.attempts == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("Alice's failure is observed before Bob is released");
    assert!(
        !reconcile.is_finished(),
        "reconcile must consume Bob's pending readiness result"
    );
    bob_proceed.send(()).expect("release bob open result");

    let err = reconcile
        .await
        .expect("reconcile task")
        .expect_err("reconcile should fail while alice is busy");
    assert!(matches!(err, AppError::AccountSessionBusy));
    assert_eq!(runtime.app_performance_snapshot().account_open.attempts, 2);
    assert!(
        ready_worker_commands(&runtime.accounts, &bob.account_id_hex)
            .await
            .same_channel(&bob_commands)
    );
    drop(alice_client);
    runtime.shutdown().await;
}

/// The six `account_startup_<stage>` operations, in startup order.
const STARTUP_STAGE_OPERATIONS: [RuntimeOp; 6] = [
    RuntimeOp::AccountStartupSpawned,
    RuntimeOp::AccountStartupOpenQueued,
    RuntimeOp::AccountStartupAccountState,
    RuntimeOp::AccountStartupSessionOpen,
    RuntimeOp::AccountStartupClientRestore,
    RuntimeOp::AccountStartupReadyHandoff,
];

fn startup_stage_snapshot(
    runtime: &MarmotAppRuntime,
    operation: RuntimeOp,
) -> crate::RuntimePerformanceSnapshot {
    runtime
        .app_performance_snapshot()
        .runtime_operations
        .into_iter()
        .find(|snapshot| snapshot.operation == operation)
        .expect("every runtime operation is exported")
}

async fn wait_for_startup_stages_to_settle(runtime: &MarmotAppRuntime) {
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while STARTUP_STAGE_OPERATIONS
            .into_iter()
            .any(|operation| startup_stage_snapshot(runtime, operation).in_flight > 0)
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("every startup stage span ends");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ready_worker_completes_one_span_per_startup_stage() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = MarmotApp::with_relays(dir.path(), vec![]);
    app.account_home()
        .create_account("alice")
        .expect("create alice");
    let runtime = MarmotAppRuntime::new(app.clone());

    runtime.accounts().reconcile().await.expect("alice starts");

    for operation in STARTUP_STAGE_OPERATIONS {
        let stage = startup_stage_snapshot(&runtime, operation);
        assert_eq!(
            (
                stage.started,
                stage.successes,
                stage.completed,
                stage.in_flight
            ),
            (1, 1, 1, 0),
            "{}",
            operation.as_str()
        );
    }
    runtime.shutdown().await;
}

// Single-threaded runtime so yield_now() steps shutdown into is_stopping() before releasing the gate.
#[tokio::test(flavor = "current_thread")]
async fn account_startup_observation_tracks_active_and_cancelled_opens() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = MarmotApp::with_relays(dir.path(), vec![]);
    app.account_home()
        .create_account("alice")
        .expect("create alice");
    let runtime = MarmotAppRuntime::new(app.clone());
    let (reached, proceed) = install_local_open_gate(&app, "alice");
    let manager = runtime.accounts();
    let reconcile = tokio::spawn(async move { manager.reconcile().await });

    wait_for_test_signal(reached, "alice session open").await;

    let active = startup_stage_snapshot(&runtime, RuntimeOp::AccountStartup);
    assert_eq!(
        (
            active.started,
            active.in_flight,
            active.completed,
            active.cancelled,
        ),
        (1, 1, 0, 0)
    );

    let shutdown = tokio::spawn({
        let runtime = runtime.clone();
        async move { runtime.shutdown().await }
    });
    while !runtime.is_stopping() {
        tokio::task::yield_now().await;
    }
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;

    proceed.send(()).expect("release alice open");

    let result = reconcile.await.expect("reconcile task");
    assert!(
        matches!(
            &result,
            Err(AppError::BlockingTask(message)) if message.contains("runtime startup cancelled")
        ),
        "expected cancelled startup error, got {result:?}"
    );
    shutdown.await.expect("shutdown task");

    let finished = startup_stage_snapshot(&runtime, RuntimeOp::AccountStartup);
    assert_eq!(
        (
            finished.started,
            finished.in_flight,
            finished.completed,
            finished.cancelled,
            finished.successes,
            finished.failures,
        ),
        (1, 0, 1, 1, 0, 0)
    );
}

/// The phases every completed session maintenance run passes through, in
/// order, inside its `worker_maintenance_due` span (mdk#2923). Since mdk#3265
/// it runs on the worker's schedule, not inside a tick.
const SESSION_MAINTENANCE_PHASES: [RuntimeOp; 3] = [
    RuntimeOp::WorkerMaintenanceAppPasses,
    RuntimeOp::WorkerMaintenanceSession,
    RuntimeOp::WorkerMaintenanceEffects,
];

/// A worker's first session maintenance run, which it makes as it opens,
/// records one span per phase inside its `worker_maintenance_due` span, and
/// the passes the worker runs as it opens record their own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_maintenance_tick_records_one_span_per_phase() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = MarmotApp::with_relays(dir.path(), vec![]);
    app.account_home()
        .create_account("alice")
        .expect("create alice");
    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.accounts().reconcile().await.expect("alice starts");

    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while startup_stage_snapshot(&runtime, RuntimeOp::WorkerMaintenanceDue).completed == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the first session maintenance run completes");

    let ticks = startup_stage_snapshot(&runtime, RuntimeOp::WorkerMaintenanceDue);
    for operation in SESSION_MAINTENANCE_PHASES {
        let phase = startup_stage_snapshot(&runtime, operation);
        assert_eq!(
            (phase.successes, phase.completed, phase.in_flight),
            (ticks.successes, ticks.completed, 0),
            "{}",
            operation.as_str()
        );
    }
    // The passes run on later loop turns, and the housekeeping batch on the
    // blocking pool, so wait for each to complete.
    for operation in [
        RuntimeOp::WorkerPresentationPass,
        RuntimeOp::WorkerAvatarPass,
        RuntimeOp::WorkerAttachmentPass,
        RuntimeOp::WorkerMaintenanceHousekeepingBatch,
    ] {
        timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
            while startup_stage_snapshot(&runtime, operation).completed == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{} completes", operation.as_str()));
    }
    runtime.shutdown().await;
}

/// Step the test's held clock by `by`, then let the worker run.
async fn advance_held_clock(by: Duration) {
    tokio::time::pause();
    tokio::time::advance(by).await;
    tokio::time::resume();
    for _ in 0..200 {
        tokio::task::yield_now().await;
    }
}

/// Wait for startup session maintenance, its guaranteed post-run
/// `WorkerMaintenanceNextDue` re-read (read #2), and any late startup turns to
/// settle on `account_ref`.
///
/// Fencing each step through `worker_round_trip` (a read command served after
/// the worker loop's due-read check that does not dirty `maintenance_due_dirty`)
/// prevents a `spawn_blocking` turn on a loaded runner from outliving
/// `advance_held_clock`'s yields and leaving a pending startup re-read to fire
/// during a later assertion (mdk#4878).
async fn settle_startup_maintenance_reads(runtime: &MarmotAppRuntime, account_ref: &str) -> u64 {
    let count = |operation| startup_stage_snapshot(runtime, operation).completed;
    let reads = || count(RuntimeOp::WorkerMaintenanceNextDue);
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while count(RuntimeOp::WorkerMaintenanceDue) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("startup session maintenance completed");
    let mut settled = reads();
    let mut quiet = false;
    for _ in 0..8 {
        advance_held_clock(Duration::from_secs(2)).await;
        crate::worker_fences::worker_round_trip(runtime, account_ref)
            .await
            .expect("worker round trip while settling startup maintenance reads");
        let current = reads();
        if current >= 2 && current == settled {
            quiet = true;
            break;
        }
        settled = current;
    }
    assert!(
        quiet,
        "WorkerMaintenanceNextDue settled for {account_ref} (last={settled})"
    );
    settled
}

/// On an idle account the account worker samples the push fetch clock only
/// while push timing is owed (mdk#2923 step B). A token change on an
/// unsettled clock goes out at once as a plain self-update and owes an
/// announce; that wakes the worker's Push job, which re-arms every 15 s
/// while it is owed, and the announce follows within 30 s, with no missed
/// wake and no busy loop. Owed timing that appears with no worker turn to
/// see it is the watchdog's to find, which runs the job.
// Holds the clock, which needs the current-thread runtime.
#[tokio::test(flavor = "current_thread")]
async fn the_worker_samples_push_timing_only_while_owed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .expect("create alice");
    let relay = Arc::new(ScriptedPushRelayClient::default());
    // Classical pin: push v1 timing; a `0x0020` group is push-v2-only (#4236).
    let app = crate::tests::push_v1_app(dir.path()).with_test_relay_client(relay.clone());
    let group = {
        let mut client = app.client(&account.label).await.expect("client");
        client
            .create_group("push timing", &[])
            .await
            .expect("group")
            .operation
            .expect("no members to resolve")
    };
    let group_hex = hex::encode(group.as_slice());
    let mut push_now_ms = crate::notifications::unix_now_ms();
    let push_override = crate::client::TestPushOverrideGuard::set(
        app.account_dir(&account.label),
        crate::client::TestPushOverride {
            now_ms: push_now_ms,
            can_fetch: true,
            turn_wake: true,
        },
    );
    let set_push_clock = |now_ms: i64| push_override.update(|over| over.now_ms = now_ms);
    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.accounts().reconcile().await.expect("alice starts");
    let count = |operation| startup_stage_snapshot(&runtime, operation).completed;
    let push_runs = || startup_stage_snapshot(&runtime, RuntimeOp::WorkerMaintenancePush).started;
    let missed = || count(RuntimeOp::WatchdogMissedWakePush);
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while count(RuntimeOp::WorkerMaintenance) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the worker opens");
    // Fifteen seconds of the worker's time and the push clock together. Tokio
    // rounds a deadline up to its next millisecond, so the worker's clock
    // moves one more: a deadline armed 15 s before the step then fires in it
    // even when no real time passed in between (mdk#3462).
    let step = async |push_now_ms: &mut i64| {
        *push_now_ms += 15_000;
        set_push_clock(*push_now_ms);
        advance_held_clock(Duration::from_millis(15_001)).await;
    };
    let gossip = || {
        app.group_push_gossip_state(&account.label, &group_hex)
            .expect("gossip state")
    };
    // A wake starts the Push job on a later turn, once the worker's clock
    // reaches its next millisecond. A fixed number of yields can end sooner
    // on a fast runner (mdk#3462), so wait until it has run since `runs`.
    let push_ran_since = async |runs: u64, what: &str| {
        timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
            while push_runs() == runs {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{what}"));
    };

    // Steps until the Push job has not run for `need` steps in a row. A
    // deadline it still holds is at most 15 s ahead, so it fires within one.
    let rest = async |push_now_ms: &mut i64, need: usize| {
        let mut quiet = 0;
        for _ in 0..10 {
            let before = push_runs();
            step(push_now_ms).await;
            quiet = if push_runs() == before { quiet + 1 } else { 0 };
            if quiet == need {
                break;
            }
        }
        quiet
    };

    // Three quiet steps, so its last look is more than one 30 s step old and
    // says nothing about now.
    assert_eq!(
        rest(&mut push_now_ms, 3).await,
        3,
        "the Push job rests with nothing owed"
    );
    let rested = push_runs();
    app.set_native_push_enabled(&account.label, true)
        .expect("native push");
    runtime
        .upsert_push_registration(
            &account.label,
            crate::PushPlatform::Fcm,
            "alice-token",
            &nostr::prelude::Keys::generate().public_key().to_hex(),
            None,
        )
        .await
        .expect("registration");
    let outcome = runtime
        .share_push_registration(&account.label)
        .await
        .expect("share");
    push_ran_since(rested, "the token change wakes the Push job").await;
    // Then let a repeat run show itself.
    advance_held_clock(Duration::ZERO).await;
    assert!(
        gossip().is_some_and(|state| state.announce_owed_at_ms.is_some()),
        "the token went out plain and owes an announce: {outcome:?} {:?}",
        gossip()
    );
    assert_eq!(
        push_runs() - rested,
        1,
        "the token change woke the Push job once"
    );
    // The wait above would also end at the next 15 s tick, through the
    // watchdog: the worker must have woken the job first.
    assert_eq!(
        missed(),
        0,
        "the worker woke its Push job on the token change"
    );
    let mut samples = 0;
    while gossip().is_some_and(|state| state.announce_owed_at_ms.is_some()) && samples < 4 {
        step(&mut push_now_ms).await;
        samples += 1;
    }
    assert!(
        gossip().is_some_and(
            |state| state.announce_owed_at_ms.is_none() && state.last_announced_at_ms.is_some()
        ),
        "the owed announce went out"
    );
    assert!(samples <= 2, "within 30 s, took {samples} samples");
    assert!(
        push_runs() - rested <= 1 + samples,
        "the Push job runs once per 15 s sample, not in a loop: {}",
        push_runs() - rested
    );
    assert_eq!(missed(), 0, "the worker woke its Push job itself");

    // Owed timing that appears with no worker turn to see it: the tick's
    // watchdog counts the miss and runs the Push job. The run that sent the
    // announce may have re-armed its 15 s retry, which would run the job
    // before the watchdog looks, so first let that fire. With the worker's
    // own per-turn wake off, only the watchdog can then find the debt.
    assert_eq!(
        rest(&mut push_now_ms, 2).await,
        2,
        "the Push job holds no deadline"
    );
    push_override.update(|over| over.turn_wake = false);
    let before_missed = push_runs();
    app.record_group_push_announce_owed(&account.label, &group_hex, push_now_ms)
        .expect("owed");
    step(&mut push_now_ms).await;
    assert_eq!(missed(), 1, "the watchdog found owed push timing");
    push_ran_since(before_missed, "and ran the Push job").await;
    runtime.shutdown().await;
}

/// Regression for #4666 worker invariants:
/// 1. When `Job::Push` is awaiting relay EOSE catch-up, `replay_changes` wakes
///    it right away instead of waiting for the 15 s fallback tick.
/// 2. When a group only has a future bounded announce retry
///    (`announce_retry_after_ms > now_ms`), `Job::Push` rests on its wall-clock
///    deadline with zero 15 s polling and zero `WatchdogMissedWakePush`.
#[tokio::test(flavor = "current_thread")]
async fn the_worker_wakes_push_on_eose_and_rests_on_future_announce_retry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .expect("create alice");
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = crate::tests::push_v1_app(dir.path()).with_test_relay_client(relay.clone());
    let group = {
        let mut client = app.client(&account.label).await.expect("client");
        client
            .create_group("push eose wake", &[])
            .await
            .expect("group")
            .operation
            .expect("no members to resolve")
    };
    let group_hex = hex::encode(group.as_slice());
    let now_ms = crate::notifications::unix_now_ms();
    app.record_group_push_announce_owed(&account.label, &group_hex, now_ms)
        .expect("owed announce");

    // Hold EOSE while the worker opens so Job::Push runs once and enters
    // awaiting_catch_up.
    relay.hold_replies(Some(|_, _| true));
    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.accounts().reconcile().await.expect("alice starts");
    let count = |operation| startup_stage_snapshot(&runtime, operation).completed;
    let push_runs = || startup_stage_snapshot(&runtime, RuntimeOp::WorkerMaintenancePush).started;
    let missed = || count(RuntimeOp::WatchdogMissedWakePush);

    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while push_runs() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("initial Job::Push ran before EOSE");
    let runs_before_eose = push_runs();

    // Pause the Tokio clock so the 15 s fallback timer cannot fire, then
    // release EOSE: replay_changes must wake Job::Push with zero clock advance.
    tokio::time::pause();
    let eose_released_at = tokio::time::Instant::now();
    relay.hold_replies(None);
    relay.release_held_replies(|_, _| true).await;
    for _ in 0..200 {
        if push_runs() > runs_before_eose {
            break;
        }
        tokio::task::yield_now().await;
    }
    let elapsed_on_paused_clock =
        tokio::time::Instant::now().saturating_duration_since(eose_released_at);
    tokio::time::resume();
    assert!(
        push_runs() > runs_before_eose,
        "EOSE replay_changes must wake Job::Push without waiting for the 15 s fallback"
    );
    assert!(
        elapsed_on_paused_clock < Duration::from_secs(1),
        "EOSE wake must happen before any fallback deadline; virtual elapsed={elapsed_on_paused_clock:?}"
    );
    assert_eq!(missed(), 0, "EOSE wake must not count as a watchdog miss");

    // Now clear the owed announce and arm only a far-future announce retry
    // (+300 s): Job::Push must rest across two 15 s ticks without polling or
    // tripping the watchdog.
    let retry_after_ms = crate::notifications::unix_now_ms() + 300_000;
    app.record_group_push_gossip_announce_with_retry(
        &account.label,
        &group_hex,
        crate::notifications::unix_now_ms(),
        Some(now_ms),
        storage_sqlite::PushAnnounceRetryPlan {
            retry_count: 0,
            retry_after_ms: Some(retry_after_ms),
            expected_retry_after_ms: None,
        },
    )
    .expect("arm future announce retry");

    // Let any in-flight settle deadline run once and observe only the future
    // wall retry, then verify two consecutive 15 s steps stay completely quiet.
    let mut quiet = 0;
    for _ in 0..5 {
        let before = push_runs();
        advance_held_clock(Duration::from_millis(15_001)).await;
        quiet = if push_runs() == before { quiet + 1 } else { 0 };
        if quiet == 2 {
            break;
        }
    }
    assert_eq!(
        quiet, 2,
        "Job::Push must rest on its future wall deadline instead of polling every 15 s"
    );
    assert_eq!(
        missed(),
        0,
        "future announce retry resting on wall deadline must not trip WatchdogMissedWakePush"
    );
    runtime.shutdown().await;
}

/// Regression for #4666 Round 4 (multi-group `Job::Push` wake): when group A
/// already holds `Job::Push` on the 15 s fallback (with `awaiting_catch_up ==
/// false`) and a new kind 447 repair ask arrives for already caught-up group B,
/// the worker immediately samples group B and pulls `Job::Push` forward to
/// group B's 3 s settle deadline so group B's ask is decided well before group
/// A's 15 s fallback, with zero `WatchdogMissedWakePush` and bounded runs.
#[tokio::test(flavor = "current_thread")]
async fn the_worker_wakes_push_for_new_group_repair_while_another_group_holds_fallback() {
    const RELAY: &str = "wss://relay.example";
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let alice_dir = tempfile::tempdir().expect("alice tempdir");
    let bob_dir = tempfile::tempdir().expect("bob tempdir");
    let config = crate::MarmotAppConfig::white_noise()
        .with_dev_settlement_quiescence_ms(0)
        .with_dev_scheduled_convergence_delay_ms(0)
        .with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID])
        .with_device_groups(false);
    let alice_app = MarmotApp::with_relay_and_config(alice_dir.path(), RELAY, config.clone())
        .with_test_relay_client(relay.clone());
    let bob_app = MarmotApp::with_relay_and_config(bob_dir.path(), RELAY, config)
        .with_test_relay_client(relay.clone());
    alice_app
        .account_home()
        .create_account("alice")
        .expect("create alice");
    let bob_account = bob_app
        .account_home()
        .create_account("bob")
        .expect("create bob");
    remember_test_member_inbox(&alice_app, &bob_account.account_id_hex, RELAY);

    let alice_runtime = MarmotAppRuntime::new(alice_app.clone());
    let plane = alice_runtime.shared_services().relay_plane().clone();
    let mut bob_client = bob_app
        .client_with_relay_plane("bob", &plane, None)
        .await
        .expect("open bob");
    bob_client.sync().await.expect("bob publishes key package");

    let mut alice_client = alice_app
        .client_with_relay_plane("alice", &plane, None)
        .await
        .expect("open alice");
    let group_a = alice_client
        .create_group("fallback-holder-a", &[bob_account.account_id_hex.as_str()])
        .await
        .expect("create group A")
        .operation
        .expect("group A");
    let group_b = alice_client
        .create_group("repair-target-b", &[bob_account.account_id_hex.as_str()])
        .await
        .expect("create group B")
        .operation
        .expect("group B");
    let group_a_hex = hex::encode(group_a.as_slice());
    let group_b_hex = hex::encode(group_b.as_slice());

    // Bob joins both groups; Alice registers and shares a push token so she
    // holds a relayable record in group B.
    let joined = bob_client.sync().await.expect("bob joins groups");
    assert!(joined.joined_groups.contains(&group_b));
    bob_client
        .accept_group_invite(&group_b)
        .expect("bob accepts group B");
    let server = nostr::prelude::Keys::generate();
    alice_app
        .set_native_push_enabled("alice", true)
        .expect("enable push");
    alice_app
        .upsert_push_registration(
            "alice",
            crate::PushPlatform::Fcm,
            "alice-token",
            &server.public_key().to_hex(),
            Some(RELAY.to_owned()),
        )
        .expect("register push");
    assert_eq!(
        alice_client
            .share_push_registration()
            .await
            .expect("share push")
            .succeeded_groups,
        2
    );

    // Put group A into disbanding-in-progress (`PushGossipGate::NotYet`) with
    // an owed announce so once group A settles on the healthy relay, `Job::Push`
    // stays armed solely on the 15 s fallback with `awaiting_catch_up == false`.
    let mut push_now_ms = crate::notifications::unix_now_ms();
    alice_client
        .disband_group(&group_a)
        .await
        .expect("start group A disband");
    assert!(
        alice_client
            .runtime
            .disbanding_in_progress(&group_a)
            .expect("disband state")
    );
    alice_app
        .record_group_push_announce_owed("alice", &group_a_hex, push_now_ms)
        .expect("arm owed announce on group A");
    drop(alice_client);

    let push_now =
        crate::client::TestPushNowGuard::set(alice_app.account_dir("alice"), push_now_ms);
    alice_runtime
        .accounts()
        .reconcile()
        .await
        .expect("alice starts");
    crate::worker_fences::worker_startup_finished(&alice_runtime, "alice")
        .await
        .expect("alice startup finished");
    let count = |operation| startup_stage_snapshot(&alice_runtime, operation).completed;
    let push_runs =
        || startup_stage_snapshot(&alice_runtime, RuntimeOp::WorkerMaintenancePush).started;
    let missed = || count(RuntimeOp::WatchdogMissedWakePush);

    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while push_runs() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("initial Job::Push ran");

    // Pause the Tokio clock and advance past group A's 3 s settle so group A
    // settles into `PushGossipGate::NotYet` and arms the 15 s fallback.
    tokio::time::pause();
    let settle_ms = i64::try_from(
        crate::client::push::PushAnnounceTiming::default()
            .catch_up_settle
            .as_millis(),
    )
    .expect("settle ms");
    for _ in 0..8 {
        push_now_ms += 500;
        push_now.set_now_ms(push_now_ms);
        tokio::time::advance(Duration::from_millis(500)).await;
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    }
    let runs_before_ask = push_runs();
    // Advance 1 s on the paused clock: Job::Push must still be resting on
    // group A's 15 s fallback (14 s remaining).
    push_now_ms += 1_000;
    push_now.set_now_ms(push_now_ms);
    tokio::time::advance(Duration::from_secs(1)).await;
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        push_runs(),
        runs_before_ask,
        "group A must be resting on the 15 s fallback before group B's ask arrives"
    );

    // Bob sends a kind 447 request in already caught-up group B.
    bob_client
        .send_app_event(
            &group_b,
            crate::messages::AppMessageIntent::PushTokenUpdate {
                version: crate::notifications::PushGossipVersion::V1,
                content: serde_json::json!({
                    "v": crate::notifications::PUSH_VERSION,
                    "tokens": []
                })
                .to_string(),
            },
        )
        .await
        .expect("bob sends kind 447 request in group B");

    let alice_storage = alice_app.account_storage("alice").expect("alice storage");
    let group_b_ask = || {
        alice_storage
            .app_storage()
            .push_repair_asks()
            .expect("read asks")
            .into_iter()
            .find(|ask| ask.group_id_hex == group_b_hex)
    };
    // Let the worker admit Bob's live event and tick the paused timer wheel by
    // 1 ms so `sleep_until(now)` for the woken `Job::Push` fires immediately
    // (Tokio rounds timer wheel entries up to the next millisecond).
    for _ in 0..200 {
        if group_b_ask().is_some() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        group_b_ask().is_some(),
        "alice worker must admit bob's kind 447 ask for group B"
    );
    tokio::time::advance(Duration::from_millis(1)).await;
    for _ in 0..200 {
        if push_runs() > runs_before_ask {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        push_runs() > runs_before_ask,
        "new repair ask on unsampled group B must wake Job::Push immediately despite group A's 15 s fallback"
    );

    // Advance by `catch_up_settle` + 500 ms (still well below group A's
    // remaining ~14 s fallback): group B's ask must be decided on its 3 s
    // settle deadline.
    let target_advance_ms = settle_ms + 500;
    let mut advanced_ms = 0_i64;
    while advanced_ms < target_advance_ms {
        push_now_ms += 500;
        advanced_ms += 500;
        push_now.set_now_ms(push_now_ms);
        tokio::time::advance(Duration::from_millis(500)).await;
        for _ in 0..30 {
            tokio::task::yield_now().await;
        }
        if group_b_ask().is_some_and(|ask| ask.decided_due_at_ms.is_some()) {
            break;
        }
    }

    let decided_ask = group_b_ask().expect("group B ask still tracked before jittered send");
    assert!(
        decided_ask.decided_due_at_ms.is_some(),
        "group B's repair ask must be decided after catch_up_settle ({settle_ms} ms) without waiting for group A's 15 s fallback"
    );
    assert!(
        advanced_ms <= target_advance_ms,
        "decision must finish within settle + margin ({target_advance_ms} ms), took {advanced_ms} ms"
    );
    let runs_delta = push_runs().saturating_sub(runs_before_ask);
    assert!(
        (2..=5).contains(&runs_delta),
        "Job::Push must run a bounded number of times for group B's sample + settle decision, ran {runs_delta} times"
    );
    assert_eq!(
        missed(),
        0,
        "multi-group Job::Push wake must not trip WatchdogMissedWakePush"
    );

    tokio::time::resume();
    alice_runtime.shutdown().await;
}

/// An account with owed untimed session maintenance work (an overdue
/// component recheck that cannot finish because the epoch-gap read fails)
/// retries 15 s after its last run by the worker's clock, as the tick did,
/// never back to back on each re-read of its due time (mdk#3265).
#[tokio::test(flavor = "current_thread")]
async fn owed_session_maintenance_retries_15_s_apart_not_back_to_back() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        crate::MarmotAppConfig::white_noise()
            .with_allow_loopback_relay_endpoints(true)
            .with_open_ranking_provider(None, Vec::new())
            .with_device_groups(false),
    )
    .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    app.account_home()
        .create_account("alice")
        .expect("create alice");
    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.accounts().reconcile().await.expect("alice starts");
    runtime
        .create_group("alice", "owed-retry", &[], None)
        .await
        .expect("alice creates a group");
    let count = |operation| startup_stage_snapshot(&runtime, operation).completed;
    let before_overdue = count(RuntimeOp::WorkerMaintenanceDue);
    runtime
        .accounts()
        .overdue_component_recheck_for_test("alice")
        .await
        .expect("the recheck is held overdue");
    // Step past the read spacing and initial retry window so one maintenance
    // run completes with the overdue recheck owed and anchors `last_run`.
    for _ in 0..17 {
        if count(RuntimeOp::WorkerMaintenanceDue) > before_overdue {
            break;
        }
        advance_held_clock(Duration::from_secs(1)).await;
    }
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while count(RuntimeOp::WorkerMaintenanceDue) == before_overdue {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the first owed session maintenance run completes");
    let runs = count(RuntimeOp::WorkerMaintenanceDue);
    // The run's retry is due 15 s after it started, so no later than 15 s
    // from here on the worker's clock.
    let after_run = tokio::time::Instant::now();
    // Ten seconds in one-second steps: past the re-read spacing each time,
    // short of the 15 s retry.
    for _ in 0..10 {
        advance_held_clock(Duration::from_secs(1)).await;
    }
    assert_eq!(
        count(RuntimeOp::WorkerMaintenanceDue),
        runs,
        "no run within 10 s"
    );
    // To 15 s and 1 ms: tokio rounds the retry's deadline up to its next
    // millisecond (mdk#3462). The run then starts once real time crosses
    // that boundary, so wait for it, then check it came within 1 s of the
    // worker's clock: a retry later than that misses the 15 s cadence.
    advance_held_clock(Duration::from_millis(5_001)).await;
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while count(RuntimeOp::WorkerMaintenanceDue) == runs {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the owed work retries");
    let retried_after = after_run.elapsed();
    assert!(
        retried_after < Duration::from_secs(16),
        "the owed work retries 15 s after its last run, not {retried_after:?}"
    );
    runtime.shutdown().await;
}

/// A group whose component recheck stays overdue, because each run returns
/// before session maintenance checks it again, is owed work, retried 15 s
/// after the last run. Reported as due now, it read as new work on every
/// re-read, and maintenance ran about once a second (mdk#3265).
// Holds the clock, which needs the current-thread runtime.
#[tokio::test(flavor = "current_thread")]
async fn an_overdue_component_recheck_runs_maintenance_at_most_once_per_15_s() {
    let root = tempfile::tempdir().expect("tempdir");
    AccountHome::open(root.path())
        .create_account("alice")
        .expect("create alice");
    // Device groups off: their passes keep the 15 s retry owed, which
    // would leave only the spin for the owed retry to hide.
    let app = MarmotApp::with_relay_and_config(
        root.path(),
        "wss://relay.example",
        crate::MarmotAppConfig::white_noise()
            .with_allow_loopback_relay_endpoints(true)
            .with_open_ranking_provider(None, Vec::new())
            .with_device_groups(false),
    )
    .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let runtime = app.runtime();
    runtime.reconcile_accounts().await.expect("alice starts");
    runtime
        .create_group("alice", "rechecked", &[], None)
        .await
        .expect("alice creates a group");
    runtime
        .accounts()
        .overdue_component_recheck_for_test("alice")
        .await
        .expect("the recheck is held overdue");
    let runs = || startup_stage_snapshot(&runtime, RuntimeOp::WorkerMaintenanceDue).completed;
    let before = runs();
    // Real time: the worker reads wall seconds from the system clock, so a
    // held tokio clock cannot show a due time that moves with now. Within
    // 5 s at most one run may come, the owed retry; a second is a spin.
    let second_run = timeout(Duration::from_secs(5), async {
        while runs() < before + 2 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(
        second_run.is_err(),
        "maintenance runs at most once per 15 s, not {} times within 5 s",
        runs() - before
    );
    // Anchor the retry to a fresh run on the paused clock. The wall-clock
    // check above catches a moving deadline but would miss an 11 s retry.
    crate::worker_fences::worker_round_trip(&runtime, "alice")
        .await
        .unwrap();
    tokio::time::pause();
    let wait_for_run = async |previous| {
        let started = std::time::Instant::now();
        while runs() == previous {
            assert!(
                started.elapsed() < ACCOUNT_OPEN_TEST_DEADLINE,
                "overdue maintenance did not run"
            );
            tokio::task::yield_now().await;
        }
        assert_eq!(runs(), previous + 1);
    };
    let baseline = runs();
    tokio::time::advance(Duration::from_secs(16)).await;
    wait_for_run(baseline).await;
    let after_run = tokio::time::Instant::now();
    tokio::time::advance(Duration::from_secs(2)).await;
    crate::worker_fences::worker_round_trip(&runtime, "alice")
        .await
        .unwrap();
    tokio::time::advance(Duration::from_millis(12_999)).await;
    crate::worker_fences::worker_round_trip(&runtime, "alice")
        .await
        .unwrap();
    assert!(after_run.elapsed() < Duration::from_secs(15));
    assert_eq!(runs(), baseline + 1, "no early retry");
    tokio::time::advance(Duration::from_millis(2)).await;
    wait_for_run(baseline + 1).await;
    tokio::time::resume();
    runtime.shutdown().await;
}

/// The worker re-reads when session maintenance next has work after a run
/// and after a command that can change state, and not after a read
/// (mdk#3265).
#[tokio::test(flavor = "current_thread")]
async fn session_maintenance_rereads_its_due_time_after_changes_only() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = relayless_app_without_device_groups(dir.path());
    app.account_home()
        .create_account("alice")
        .expect("create alice");
    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.accounts().reconcile().await.expect("alice starts");
    let count = |operation| startup_stage_snapshot(&runtime, operation).completed;
    // Change-driven reads only: the watchdog's tick times its own read
    // apart, as `WatchdogMaintenanceNextDue`, so a tick in any window below
    // adds nothing here.
    let reads = || count(RuntimeOp::WorkerMaintenanceNextDue);
    // A re-read can wait on the read spacing's timer, which tokio rounds up
    // to its next millisecond, so it lands once real time crosses that
    // boundary, after however many yields (mdk#3462). Wait for it under the
    // deadline rather than a fixed number of yields. A maintenance run is
    // followed by a re-read of its own (the watchdog's real-time tick can
    // start one), so the change's re-read must come before any run.
    let reread_since = async |before: u64, what: &str| {
        let runs = count(RuntimeOp::WorkerMaintenanceDue);
        timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
            while reads() == before && count(RuntimeOp::WorkerMaintenanceDue) == runs {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{what}"));
        assert_eq!(
            count(RuntimeOp::WorkerMaintenanceDue),
            runs,
            "{what}, before any maintenance run"
        );
    };
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while count(RuntimeOp::WorkerMaintenanceDue) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the first session maintenance run completes");
    // The first read planned the run; the run is followed by another, once
    // the read spacing has passed.
    let planned = reads();
    advance_held_clock(Duration::from_secs(2)).await;
    reread_since(planned, "a run is followed by a re-read").await;
    // Startup's last background turns (a route refresh, a checkpoint) can
    // land late under load and re-read, as they should. Step until a quiet
    // 2 s window shows the worker has settled.
    let mut settled = reads();
    let mut quiet = false;
    for _ in 0..5 {
        advance_held_clock(Duration::from_secs(2)).await;
        if reads() == settled {
            quiet = true;
            break;
        }
        settled = reads();
    }
    assert!(quiet, "with nothing changing, the re-reads stop");

    runtime
        .key_package_maintenance_status("alice")
        .await
        .expect("status reads");
    let policy = runtime
        .periodic_maintenance_policy("alice")
        .await
        .expect("policy reads");
    advance_held_clock(Duration::from_secs(2)).await;
    assert_eq!(reads(), settled, "a read changes nothing");

    runtime
        .set_periodic_maintenance_policy("alice", policy)
        .await
        .expect("policy writes");
    advance_held_clock(Duration::from_secs(2)).await;
    reread_since(settled, "a state change is followed by a re-read").await;
    runtime.shutdown().await;
}

/// Staging and binding an outgoing attachment upload wakes the account
/// worker's attachment pass immediately so the pass arms its polling cadence
/// instead of letting the watchdog report `WatchdogMissedWakeAttachmentPass`
/// while the upload is in flight or awaiting promotion (mdk#2923, mdk#3265).
#[tokio::test(flavor = "current_thread")]
async fn staged_upload_wakes_attachment_pass_without_watchdog_missed_wake() {
    use crate::client::upload_cleanup_tests::{EndpointReplies, UploadGate, gated_upload_endpoint};
    let dir = tempfile::tempdir().expect("tempdir");
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let gate = Arc::new(UploadGate::default());
    let (upload_url, _puts, server) =
        gated_upload_endpoint(Some(gate.clone()), EndpointReplies::default()).await;
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        crate::MarmotAppConfig::default()
            .with_deployment(crate::MarmotDeployment {
                new_group_media_endpoints: vec![upload_url.clone()],
                ..crate::MarmotDeployment::neutral()
            })
            .with_allow_loopback_blob_endpoints(true)
            .with_device_groups(false),
    )
    .with_test_relay_client(relay);
    app.account_home()
        .create_account("alice")
        .expect("create alice");
    let mut client = app.client("alice").await.expect("open alice");
    let group = client
        .create_group("upload wake", &[])
        .await
        .expect("create group")
        .operation
        .expect("eligible fixture members");
    drop(client);

    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.accounts().reconcile().await.expect("alice starts");
    let count = |operation| startup_stage_snapshot(&runtime, operation).completed;
    let tick = async || {
        let ticks = count(RuntimeOp::WorkerMaintenance);
        advance_held_clock(Duration::from_secs(15)).await;
        timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
            while count(RuntimeOp::WorkerMaintenance) == ticks {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("watchdog tick completed");
    };
    // Settle startup passes until two consecutive 15 s ticks run no attachment
    // pass (so AttachmentPass is resting on its hourly floor).
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while count(RuntimeOp::WorkerMaintenance) == 0
            || count(RuntimeOp::WorkerAttachmentPass) == 0
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("startup passes completed");
    let mut quiet = 0;
    for _ in 0..10 {
        let before = count(RuntimeOp::WorkerAttachmentPass);
        tick().await;
        quiet = if count(RuntimeOp::WorkerAttachmentPass) == before {
            quiet + 1
        } else {
            0
        };
        if quiet == 2 {
            break;
        }
    }
    assert_eq!(quiet, 2, "attachment pass settled onto its hourly floor");
    assert_eq!(
        count(RuntimeOp::WatchdogMissedWakeAttachmentPass),
        0,
        "no missed wake during startup settle"
    );

    let passes_before_upload = count(RuntimeOp::WorkerAttachmentPass);
    let entered = gate.entered.notified();
    let upload_runtime = runtime.clone();
    let upload_group = group.clone();
    let upload_task = tokio::spawn(async move {
        upload_runtime
            .upload_media(
                "alice",
                &upload_group,
                crate::MediaUploadRequest {
                    attachments: vec![crate::MediaUploadAttachmentRequest {
                        file_name: "staged.bin".into(),
                        media_type: "application/octet-stream".into(),
                        plaintext: vec![7; 1024],
                        dim: None,
                        thumbhash: None,
                    }],
                    caption: None,
                    send: false,
                    blossom_server: Some(upload_url),
                    message_tags: Vec::new(),
                },
            )
            .await
    });
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, entered)
        .await
        .expect("upload staged its row and reached the PUT gate");

    // SendStaging::stage must have woken AttachmentPass immediately, before
    // any watchdog tick fires.
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while count(RuntimeOp::WorkerAttachmentPass) == passes_before_upload {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("SendStaging::stage woke AttachmentPass without waiting for the watchdog");

    // Advance across a watchdog tick while the upload row is still staged in
    // flight: AttachmentPass must have armed its 15 s polling cadence and
    // record zero missed wakes.
    tick().await;
    assert_eq!(
        count(RuntimeOp::WatchdogMissedWakeAttachmentPass),
        0,
        "in-flight staged upload must not trigger WatchdogMissedWakeAttachmentPass"
    );

    // Release the upload so SendStaging::bind runs, then tick again while the
    // bound send=false upload remains staged awaiting promotion or expiry.
    gate.release.add_permits(1);
    let uploaded = timeout(ACCOUNT_OPEN_TEST_DEADLINE, upload_task)
        .await
        .expect("upload finished")
        .expect("upload task joined")
        .expect("upload succeeded");
    assert_eq!(uploaded.attachments.len(), 1);
    tick().await;
    assert_eq!(
        count(RuntimeOp::WatchdogMissedWakeAttachmentPass),
        0,
        "bound staged upload must not trigger WatchdogMissedWakeAttachmentPass"
    );

    server.abort();
    runtime.shutdown_and_close().await.unwrap();
}

/// Admitting a live group frame through the native replay path marks session
/// maintenance due-time dirty so the worker re-reads `maintenance_due()`
/// without waiting for the 15 s watchdog tick (mdk#2923, mdk#3265).
#[tokio::test(flavor = "current_thread")]
async fn native_admission_rereads_session_maintenance_due_without_watchdog() {
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let alice_dir = tempfile::tempdir().expect("alice tempdir");
    let bob_dir = tempfile::tempdir().expect("bob tempdir");
    let config = crate::MarmotAppConfig::default().with_device_groups(false);
    let alice_app =
        MarmotApp::with_relay_and_config(alice_dir.path(), "wss://relay.example", config.clone())
            .with_test_relay_client(relay.clone());
    let bob_app = MarmotApp::with_relay_and_config(bob_dir.path(), "wss://relay.example", config)
        .with_test_relay_client(relay.clone());
    alice_app
        .account_home()
        .create_account("alice")
        .expect("create alice");
    let bob_account = bob_app
        .account_home()
        .create_account("bob")
        .expect("create bob");
    remember_test_member_inbox(
        &alice_app,
        &bob_account.account_id_hex,
        "wss://relay.example",
    );

    let bob_runtime = MarmotAppRuntime::new(bob_app.clone());
    let plane = bob_runtime.shared_services().relay_plane().clone();
    let mut bob_client = bob_app
        .client_with_relay_plane("bob", &plane, None)
        .await
        .expect("open bob");
    bob_client.sync().await.expect("bob publishes key package");
    let mut alice_client = alice_app
        .client_with_relay_plane("alice", &plane, None)
        .await
        .expect("open alice");
    let group = alice_client
        .create_group("native due", &[bob_account.account_id_hex.as_str()])
        .await
        .expect("alice creates group")
        .operation
        .expect("eligible fixture members");
    let joined = bob_client.sync().await.expect("bob joins group");
    assert!(
        joined.joined_groups.contains(&group),
        "bob joined the shared group before starting runtime"
    );
    bob_client
        .accept_group_invite(&group)
        .expect("bob accepts group invite");
    drop(bob_client);

    bob_runtime
        .accounts()
        .reconcile()
        .await
        .expect("bob worker starts");
    crate::worker_fences::worker_startup_finished(&bob_runtime, "bob")
        .await
        .expect("bob startup finished");
    let count = |operation| startup_stage_snapshot(&bob_runtime, operation).completed;
    let reads = || count(RuntimeOp::WorkerMaintenanceNextDue);
    let settled = settle_startup_maintenance_reads(&bob_runtime, "bob").await;

    // Alice sends a live group message; Bob's worker admits it through the
    // native replay ingress (`LiveDeliveryOutcome::Skipped` -> `admit_native_turn`).
    let mut bob_events = bob_runtime.subscribe();
    let watchdog_before = count(RuntimeOp::WatchdogMaintenanceNextDue);
    alice_client
        .send(&group, b"hello through native ingress")
        .await
        .expect("alice sends message");
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        loop {
            match bob_events.recv().await {
                Ok(MarmotAppEvent::MessageReceived(_)) => {
                    break;
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    panic!("bob runtime events closed before native message admission");
                }
            }
        }
    })
    .await
    .expect("bob admitted alice's message via native ingress");

    // Advance just past the 1 s due-read spacing (well short of the 15 s
    // watchdog tick): native admission must trigger `WorkerMaintenanceNextDue`
    // without waiting for the watchdog.
    advance_held_clock(Duration::from_secs(2)).await;
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while reads() == settled {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("native admission triggered WorkerMaintenanceNextDue");
    assert_eq!(
        count(RuntimeOp::WatchdogMaintenanceNextDue),
        watchdog_before,
        "re-read happened via native admission, not the 15 s watchdog"
    );
    assert_eq!(
        count(RuntimeOp::WatchdogMissedWakeSessionMaintenance),
        0,
        "native admission must not miss a session-maintenance wake"
    );

    drop(alice_client);
    bob_runtime.shutdown_and_close().await.unwrap();
}

/// A local submission whose relay publish fails leaves a timed fanout retry in
/// `marmot-session`; the worker marks session maintenance due-time dirty so it
/// re-reads `try_maintenance_due()` without waiting for the 15 s watchdog
/// (mdk#2923, mdk#3265).
// Uses `advance_held_clock` (paused tokio clock), which requires current_thread.
#[tokio::test(flavor = "current_thread")]
async fn local_submission_relay_retry_rereads_maintenance_due_without_watchdog() {
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let alice_dir = tempfile::tempdir().expect("alice tempdir");
    let config = crate::MarmotAppConfig::default().with_device_groups(false);
    let alice_app =
        MarmotApp::with_relay_and_config(alice_dir.path(), "wss://relay.example", config)
            .with_test_relay_client(relay.clone());
    alice_app
        .account_home()
        .create_account("alice")
        .expect("create alice");

    let alice_runtime = MarmotAppRuntime::new(alice_app.clone());
    let plane = alice_runtime.shared_services().relay_plane().clone();
    let mut alice_client = alice_app
        .client_with_relay_plane("alice", &plane, None)
        .await
        .expect("open alice");
    let group = alice_client
        .create_group("local submit due", &[])
        .await
        .expect("alice creates group")
        .operation
        .expect("group id");
    drop(alice_client);

    alice_runtime
        .accounts()
        .reconcile()
        .await
        .expect("alice worker starts");
    crate::worker_fences::worker_startup_finished(&alice_runtime, "alice")
        .await
        .expect("alice startup finished");
    let count = |operation| startup_stage_snapshot(&alice_runtime, operation).completed;
    let reads = || count(RuntimeOp::WorkerMaintenanceNextDue);
    let settled = settle_startup_maintenance_reads(&alice_runtime, "alice").await;

    let alice_account_id = alice_app
        .account_home()
        .account("alice")
        .expect("alice account")
        .account_id_hex;
    // Fail the publish as possibly exposed (`pre_send: false`) so
    // `publish_next_local_submission` attempts the row, commits the send, and
    // marks `maintenance_due_dirty_from_client` for an immediate due re-read.
    relay.fail_publishes_as_possibly_exposed();
    let watchdog_before = count(RuntimeOp::WatchdogMaintenanceNextDue);
    alice_runtime
        .submit_text(
            "alice",
            &group,
            "retry me via maintenance".into(),
            "tok-local-retry-1".into(),
        )
        .await
        .expect("local submission admitted");

    advance_held_clock(Duration::from_secs(2)).await;
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while reads() == settled {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("local submission triggered WorkerMaintenanceNextDue");
    assert_eq!(
        count(RuntimeOp::WatchdogMaintenanceNextDue),
        watchdog_before,
        "re-read happened via local submission, not the 15 s watchdog"
    );
    assert!(
        super::account_worker::session_maintenance_planned_wall(&alice_account_id)
            .flatten()
            .is_some(),
        "re-read must leave SessionMaintenance armed with a valid planned deadline"
    );

    // Step across a full 15 s watchdog interval to confirm no missed wake is
    // recorded after the local-submission re-read.
    advance_held_clock(Duration::from_secs(16)).await;
    assert_eq!(
        count(RuntimeOp::WatchdogMissedWakeSessionMaintenance),
        0,
        "local submission retry backoff must not miss a session-maintenance wake"
    );

    alice_runtime.shutdown_and_close().await.unwrap();
}

/// Off-worker maintenance state changes (onboarding completion, relay-list
/// replication) wake only the targeted account's worker to re-read session
/// maintenance due-time and check KeyPackage catch-up without waiting for the
/// 15 s watchdog (mdk#2923, mdk#3265).
// Uses `advance_held_clock` (paused tokio clock), which requires current_thread.
#[tokio::test(flavor = "current_thread")]
async fn maintenance_state_changed_wake_rereads_maintenance_and_wakes_key_package_catch_up() {
    use cgka_traits::storage::MaintenanceStorage;
    use nostr::prelude::ToBech32;

    let relay = Arc::new(ScriptedPushRelayClient::default());
    let dir = tempfile::tempdir().expect("tempdir");
    let config = crate::MarmotAppConfig::default().with_device_groups(false);
    let app = MarmotApp::with_relay_and_config(dir.path(), "wss://relay.example", config)
        .with_test_relay_client(relay.clone());
    let secret = nostr::prelude::Keys::generate()
        .secret_key()
        .to_bech32()
        .expect("bech32 secret");
    let alice = app
        .account_home()
        .import_nostr_account_idempotent(&secret)
        .expect("import alice")
        .account()
        .clone();
    let runtime = MarmotAppRuntime::new(app.clone());
    let plane = runtime.shared_services().relay_plane().clone();
    let mut alice_client = app
        .client_with_relay_plane(&alice.label, &plane, None)
        .await
        .expect("open alice");
    alice_client
        .sync()
        .await
        .expect("alice publishes key package");
    drop(alice_client);

    // Backdate the published KeyPackage's refresh deadline BEFORE opening the
    // worker so read-state mirrors start consistent, and place the account in
    // incomplete onboarding so `MaintenancePasses::Onboarding` defers
    // KeyPackage catch-up until setup completes.
    let storage = app.account_storage(&alice.label).expect("alice storage");
    let mut lifecycle = storage
        .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
        .expect("read lifecycle")
        .expect("published lifecycle");
    lifecycle.refresh_at = Some(cgka_traits::Timestamp(
        crate::unix_now_seconds().saturating_sub(60),
    ));
    storage
        .put_key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID, &lifecycle)
        .expect("save backdated lifecycle");
    drop(storage);
    super::onboarding::tests::seed_worker_allowed_incomplete_onboarding(&runtime, &alice);

    runtime.accounts().reconcile().await.expect("alice starts");

    let count = |operation| startup_stage_snapshot(&runtime, operation).completed;
    let reads = || count(RuntimeOp::WorkerMaintenanceNextDue);
    let catch_ups = || count(RuntimeOp::WorkerMaintenanceKeyPackageCatchUp);
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while count(RuntimeOp::WorkerMaintenanceDue) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("alice startup maintenance finished");
    // Incomplete onboarding gates `worker_round_trip`, so wait under the
    // deadline for the guaranteed post-`WorkerMaintenanceDue` re-read (read #2)
    // before checking for a quiet step (mdk#4878).
    advance_held_clock(Duration::from_secs(2)).await;
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while reads() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("post-maintenance WorkerMaintenanceNextDue completed");
    let mut settled = reads();
    let mut quiet = false;
    for _ in 0..6 {
        advance_held_clock(Duration::from_secs(2)).await;
        if reads() == settled {
            quiet = true;
            break;
        }
        settled = reads();
    }
    assert!(quiet, "WorkerMaintenanceNextDue settled");
    let catch_ups_before = catch_ups();
    assert_eq!(
        catch_ups_before, 0,
        "KeyPackage catch-up stays deferred while onboarding is incomplete"
    );

    let watchdog_before = count(RuntimeOp::WatchdogMaintenanceNextDue);
    // Another account's maintenance-state wake does not re-read or catch up alice.
    app.inner
        .device_group_wakes
        .maintenance_state_changed("bob");
    advance_held_clock(Duration::from_secs(2)).await;
    assert_eq!(reads(), settled, "unrelated account wake must not re-read");
    assert_eq!(
        catch_ups(),
        catch_ups_before,
        "unrelated account wake must not run KeyPackage catch-up"
    );

    // Completing onboarding through `save_onboarding` flips
    // `MaintenancePasses::Run` and emits `DeviceGroupWake::MaintenanceStateChanged`
    // (keyed by `account_id_hex`), triggering BOTH a due re-read AND KeyPackage
    // catch-up before the 15 s watchdog tick fires.
    super::onboarding::tests::mark_onboarding_ready(&runtime, &alice.account_id_hex);
    advance_held_clock(Duration::from_secs(2)).await;
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while reads() == settled || catch_ups() == catch_ups_before {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect(
        "onboarding completion wake triggered both WorkerMaintenanceNextDue and WorkerMaintenanceKeyPackageCatchUp",
    );

    assert_eq!(
        count(RuntimeOp::WatchdogMaintenanceNextDue),
        watchdog_before,
        "external maintenance wakes ran before the 15 s watchdog"
    );
    assert_eq!(count(RuntimeOp::WatchdogMissedWakeSessionMaintenance), 0);
    assert_eq!(count(RuntimeOp::WatchdogMissedWakeKeyPackageCatchUp), 0);

    runtime.shutdown_and_close().await.unwrap();
}

/// `begin_relay_list_replication` resolves a caller-chosen non-hex account
/// label to `account_id_hex` before broadcasting `MaintenanceStateChanged`,
/// and the worker matches `account_id_hex` only so namespaces never collide
/// (mdk#2923, mdk#3265).
// Uses `advance_held_clock` (paused tokio clock), which requires current_thread.
#[tokio::test(flavor = "current_thread")]
async fn begin_relay_list_replication_resolves_non_hex_label_to_account_id_wake() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = crate::MarmotAppConfig::default().with_device_groups(false);
    let app = MarmotApp::with_relays_and_config(dir.path(), vec![], config);
    let alice = app
        .account_home()
        .create_account("alice")
        .expect("create alice");
    assert_ne!(
        alice.label, alice.account_id_hex,
        "test requires distinct non-hex label and account_id_hex"
    );
    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.accounts().reconcile().await.expect("alice starts");
    crate::worker_fences::worker_startup_finished(&runtime, "alice")
        .await
        .expect("alice startup finished");

    let count = |operation| startup_stage_snapshot(&runtime, operation).completed;
    let reads = || count(RuntimeOp::WorkerMaintenanceNextDue);
    let settled = settle_startup_maintenance_reads(&runtime, "alice").await;

    let watchdog_before = count(RuntimeOp::WatchdogMaintenanceNextDue);
    // Raw label does not match the `account_id_hex`-only wake filter.
    app.inner
        .device_group_wakes
        .maintenance_state_changed("alice");
    advance_held_clock(Duration::from_secs(2)).await;
    crate::worker_fences::worker_round_trip(&runtime, "alice")
        .await
        .expect("alice worker processed non-matching wake");
    assert_eq!(
        reads(),
        settled,
        "raw account label must not match account_id_hex wake filter"
    );

    // `begin_relay_list_replication` accepts the label, resolves it to
    // `account_id_hex`, and wakes alice's worker before the 15 s watchdog.
    app.begin_relay_list_replication("alice", Vec::new(), &[], &[])
        .expect("begin relay list replication");
    advance_held_clock(Duration::from_secs(2)).await;
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while reads() == settled {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("begin_relay_list_replication triggered WorkerMaintenanceNextDue via account_id_hex");
    assert_eq!(
        count(RuntimeOp::WatchdogMaintenanceNextDue),
        watchdog_before,
        "relay-list replication wake ran before the 15 s watchdog"
    );
    assert_eq!(count(RuntimeOp::WatchdogMissedWakeSessionMaintenance), 0);

    runtime.shutdown_and_close().await.unwrap();
}

/// Promoting a staged `pending_replacement` via `PublishKeyPackage` sets
/// `key_package_lifecycle_changed` so `Job::KeyPackageCatchUp` re-arms from
/// the disarmed `(false, None)` state for the newly published package's
/// `refresh_at` (mdk#2923, mdk#3265).
// Uses `advance_held_clock` (paused tokio clock), which requires current_thread.
#[tokio::test(flavor = "current_thread")]
async fn publish_key_package_after_pending_replacement_marks_lifecycle_and_rearms_catch_up() {
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let dir = tempfile::tempdir().expect("tempdir");
    let config = crate::MarmotAppConfig::default()
        .with_device_groups(false)
        .with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID]);
    let app = MarmotApp::with_relay_and_config(dir.path(), "wss://relay.example", config)
        .with_test_relay_client(relay.clone());
    let alice = app
        .account_home()
        .create_account("alice")
        .expect("create alice");

    let runtime = MarmotAppRuntime::new(app.clone());
    let plane = runtime.shared_services().relay_plane().clone();
    let mut client = app
        .client_with_relay_plane("alice", &plane, None)
        .await
        .expect("open alice");
    client.sync().await.expect("initial key package publish");

    // Fail KeyPackage (kind 30443) publishes while keeping relay-list checks
    // succeeding so `rotate_key_package` reaches `publish_fresh_key_package_announced`,
    // stages `pending_replacement`, and leaves `key_package_catch_up_plan()`
    // disarmed as `(false, None)`.
    relay.fail_publishes_of_kind(30443);
    client.key_package_lifecycle_changed = false;
    assert!(client.rotate_key_package().await.is_err());
    assert!(
        client.key_package_lifecycle_changed,
        "failed rotate_key_package must still mark key_package_lifecycle_changed"
    );
    assert_eq!(
        client.key_package_catch_up_plan().unwrap(),
        marmot_session::KeyPackageCatchUpPlan::default(),
        "single suite with pending_replacement disarms catch-up"
    );
    drop(client);

    runtime.accounts().reconcile().await.expect("alice starts");
    crate::worker_fences::worker_startup_finished(&runtime, "alice")
        .await
        .expect("alice startup finished");
    let count = |operation| startup_stage_snapshot(&runtime, operation).completed;
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while count(RuntimeOp::WorkerMaintenanceDue) == 0
            || super::account_worker::key_package_catch_up_armed_wall(&alice.account_id_hex)
                .is_none()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("startup maintenance finished");
    assert_eq!(
        super::account_worker::key_package_catch_up_armed_wall(&alice.account_id_hex),
        Some(None),
        "worker must disarm Job::KeyPackageCatchUp when pending_replacement yields (false, None)"
    );

    let watchdog_before = count(RuntimeOp::WatchdogMaintenanceNextDue);
    // Re-allow publishes and promote the pending replacement via the host
    // `PublishKeyPackage` command (`publish_key_package_from_lifecycle`).
    relay.allow_all_publish_kinds();
    runtime
        .publish_key_package("alice")
        .await
        .expect("publish_key_package promotes pending replacement");

    // `publish_key_package_from_lifecycle` sets `key_package_lifecycle_changed`,
    // waking `Job::KeyPackageCatchUp` to re-arm its wall-clock deadline for the
    // newly promoted KeyPackage immediately before the 15 s watchdog tick.
    let rearmed_wall = timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        loop {
            if let Some(Some(wall)) =
                super::account_worker::key_package_catch_up_armed_wall(&alice.account_id_hex)
            {
                break wall;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("publish_key_package must re-arm Job::KeyPackageCatchUp from the disarmed state");
    assert!(
        rearmed_wall > crate::unix_now_seconds(),
        "re-armed KeyPackageCatchUp deadline must point to the promoted package's future refresh_at"
    );
    assert_eq!(
        count(RuntimeOp::WatchdogMaintenanceNextDue),
        watchdog_before,
        "KeyPackageCatchUp re-armed via key_package_lifecycle_changed, not the 15 s watchdog"
    );

    advance_held_clock(Duration::from_secs(16)).await;
    assert_eq!(count(RuntimeOp::WatchdogMissedWakeKeyPackageCatchUp), 0);
    assert_eq!(count(RuntimeOp::WatchdogMissedWakeSessionMaintenance), 0);

    runtime.shutdown_and_close().await.unwrap();
}

/// Admitting a Welcome on a live running worker arms `Job::PostJoin` and
/// re-reads session maintenance before the watchdog tick fires, so neither
/// `WatchdogMissedWakePostJoin` nor `WatchdogMissedWakeSessionMaintenance`
/// triggers (mdk#2923, mdk#3265).
// Uses `advance_held_clock` (paused tokio clock), which requires current_thread.
#[tokio::test(flavor = "current_thread")]
async fn live_welcome_admission_arms_post_join_without_watchdog() {
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let alice_dir = tempfile::tempdir().expect("alice tempdir");
    let bob_dir = tempfile::tempdir().expect("bob tempdir");
    let config = crate::MarmotAppConfig::default().with_device_groups(false);
    let alice_app =
        MarmotApp::with_relay_and_config(alice_dir.path(), "wss://relay.example", config.clone())
            .with_test_relay_client(relay.clone());
    let bob_app = MarmotApp::with_relay_and_config(bob_dir.path(), "wss://relay.example", config)
        .with_test_relay_client(relay.clone());
    alice_app
        .account_home()
        .create_account("alice")
        .expect("create alice");
    let bob_account = bob_app
        .account_home()
        .create_account("bob")
        .expect("create bob");
    remember_test_member_inbox(
        &alice_app,
        &bob_account.account_id_hex,
        "wss://relay.example",
    );

    let bob_runtime = MarmotAppRuntime::new(bob_app.clone());
    let plane = bob_runtime.shared_services().relay_plane().clone();
    let mut bob_client = bob_app
        .client_with_relay_plane("bob", &plane, None)
        .await
        .expect("open bob");
    bob_client.sync().await.expect("bob publishes key package");
    drop(bob_client);

    bob_runtime
        .accounts()
        .reconcile()
        .await
        .expect("bob worker starts");
    crate::worker_fences::worker_startup_finished(&bob_runtime, "bob")
        .await
        .expect("bob startup finished");

    let mut alice_client = alice_app
        .client_with_relay_plane("alice", &plane, None)
        .await
        .expect("open alice");

    let count = |operation| startup_stage_snapshot(&bob_runtime, operation).completed;
    let _ = settle_startup_maintenance_reads(&bob_runtime, "bob").await;

    let post_join_before = count(RuntimeOp::WorkerMaintenancePostJoin);
    let mut bob_events = bob_runtime.subscribe();
    let group = alice_client
        .create_group(
            "live welcome post-join",
            &[bob_account.account_id_hex.as_str()],
        )
        .await
        .expect("alice creates group")
        .operation
        .expect("group id");

    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        loop {
            match bob_events.recv().await {
                Ok(MarmotAppEvent::GroupJoined { group_id, .. }) if group_id == group => break,
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    panic!("bob runtime events closed before GroupJoined");
                }
            }
        }
    })
    .await
    .expect("bob admitted live Welcome");

    // Step across a full watchdog interval: `Job::PostJoin` must run on its
    // armed schedule without tripping `WatchdogMissedWakePostJoin` or
    // `WatchdogMissedWakeSessionMaintenance`.
    advance_held_clock(Duration::from_secs(16)).await;
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while count(RuntimeOp::WorkerMaintenancePostJoin) == post_join_before {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("live Welcome admission ran Job::PostJoin on its armed schedule");
    assert_eq!(
        count(RuntimeOp::WatchdogMissedWakePostJoin),
        0,
        "live Welcome admission must arm Job::PostJoin before the watchdog"
    );
    assert_eq!(
        count(RuntimeOp::WatchdogMissedWakeSessionMaintenance),
        0,
        "live Welcome admission must not miss a session-maintenance wake"
    );

    drop(alice_client);
    bob_runtime.shutdown_and_close().await.unwrap();
}

/// Another account's activity runs none of this account's passes; its own
/// does (mdk#2923).
#[tokio::test(start_paused = true)]
async fn another_accounts_wake_runs_no_pass_here() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = MarmotApp::with_relays(dir.path(), vec![]);
    app.account_home()
        .create_account("alice")
        .expect("create alice");
    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.accounts().reconcile().await.expect("alice starts");
    crate::worker_fences::worker_startup_finished(&runtime, "alice")
        .await
        .expect("alice finishes startup");

    let count = |operation| startup_stage_snapshot(&runtime, operation).completed;
    let passes = || {
        (
            count(RuntimeOp::WorkerAttachmentPass),
            count(RuntimeOp::WorkerPresentationPass),
        )
    };
    // A paused timer advances only once runnable work and spawn_blocking jobs
    // have drained. Get past the first maintenance tick and its 1 s due-time
    // re-read, then measure both wakes before the next 15 s tick or retry.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let before = passes();
    assert!(count(RuntimeOp::WorkerMaintenance) > 0 && count(RuntimeOp::WorkerMaintenanceDue) > 0);
    assert!(before.0 > 0 && before.1 > 0, "both startup passes ran");

    app.inner.presentation_signals.wake_account("bob");
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(passes(), before, "bob's wake runs no pass for alice");

    app.inner.presentation_signals.wake_account("alice");
    tokio::time::sleep(Duration::from_millis(1)).await;
    let after = passes();
    assert!(
        after.0 > before.0 && after.1 > before.1,
        "alice's own wake runs both passes"
    );
    runtime.shutdown().await;
}

/// Work created without a wake is a missed wake: the next tick's watchdog
/// counts it and runs the pass, so it waits at most one tick (mdk#2923 step
/// B). Here an avatar request goes straight to storage, which wakes nothing.
#[tokio::test(start_paused = true)]
async fn work_created_without_a_wake_is_counted_and_run_by_the_watchdog() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = MarmotApp::with_relays(dir.path(), vec![]);
    app.account_home()
        .create_account("alice")
        .expect("create alice");
    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.accounts().reconcile().await.expect("alice starts");
    crate::worker_fences::worker_startup_finished(&runtime, "alice")
        .await
        .expect("alice finishes startup");

    let count = |operation| startup_stage_snapshot(&runtime, operation).completed;
    // A paused timer advances only once runnable work and spawn_blocking jobs
    // have drained, so each sleep returns with the worker idle. Two ticks run
    // out what startup left due: a local-submission deadline wakes the
    // account, and its presentation pass sets the avatar pass due.
    tokio::time::sleep(Duration::from_secs(31)).await;
    let passes = count(RuntimeOp::WorkerAvatarPass);
    assert!(count(RuntimeOp::WorkerMaintenance) >= 2 && passes > 0);
    assert_eq!(count(RuntimeOp::WatchdogMissedWakeAvatarPass), 0);

    let alice_storage = app.account_storage("alice").expect("alice's storage");
    alice_storage
        .app_storage()
        .set_automatic_fetch_policy(
            &storage_sqlite::AutomaticFetchPolicy {
                host_policy: storage_sqlite::AutoFetchHostPolicy::AllowSenderLocators,
                ..Default::default()
            },
            crate::unix_now_seconds(),
        )
        .expect("policy");
    alice_storage
        .app_storage()
        .request_avatar_acquisition(
            "owner",
            &crate::SelectedAvatar::RemoteImage {
                url: "https://example.com/a.png".into(),
                cache_key: "a".into(),
            },
            false,
        )
        .expect("request");
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(
        count(RuntimeOp::WorkerAvatarPass),
        passes,
        "nothing woke it"
    );

    tokio::time::sleep(Duration::from_secs(15)).await;
    assert_eq!(
        count(RuntimeOp::WatchdogMissedWakeAvatarPass),
        1,
        "the next tick's watchdog counts the miss"
    );
    assert!(
        count(RuntimeOp::WorkerAvatarPass) > passes,
        "and runs the pass"
    );
    runtime.shutdown().await;
}

/// What idle ticks do once a worker's startup housekeeping has settled
/// (mdk#2923 §4): no writer transaction on the app or session database, no blocking-pool housekeeping
/// batch, media sweep or upload promotion, and no attachment or
/// presentation pass, while every tick still runs its phases. That includes
/// an offline account's replay flush, which repeated its writes every tick
/// until mdk#3238.
// Pauses the clock, which needs the current-thread runtime.
#[tokio::test(flavor = "current_thread")]
async fn idle_ticks_take_no_writer_and_spawn_no_housekeeping() {
    let dir = tempfile::tempdir().expect("tempdir");
    let idle = idle_ticks_run_nothing(relayless_app_without_device_groups(dir.path())).await;
    idle.runtime.shutdown().await;
    assert_eq!(
        idle.app_writes, 0,
        "an idle tick takes no app-storage writer transaction"
    );
    assert_eq!(
        idle.session_writes, 0,
        "an idle tick takes no session-storage writer transaction"
    );
}

/// The same with device groups on and backups off (mdk#2923, review C1): no
/// recovery key is kept, so no backup pass or condemned-blob delete can run,
/// and history dispatch runs once at startup, then stops. Before, an absent
/// backup schedule counted as due at once and dispatch retried every 15 s.
/// The tick's device-group upkeep writes nothing either (mdk#3479); a
/// settled device group's is checked in
/// `a_settled_device_groups_maintenance_takes_no_writer`.
#[cfg(feature = "test-policy-overrides")]
#[tokio::test(flavor = "current_thread")]
async fn idle_ticks_with_device_groups_and_no_backups_stop_history_dispatch() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = MarmotApp::with_relays_and_config(
        dir.path(),
        vec![],
        crate::MarmotAppConfig::white_noise()
            .with_allow_loopback_relay_endpoints(true)
            .with_open_ranking_provider(None, Vec::new())
            .with_device_groups(true),
    );
    assert!(app.device_groups_enabled());
    let idle = idle_ticks_run_nothing(app.clone()).await;
    assert!(
        idle.dispatched_at_startup > 0,
        "history dispatch ran at startup, before it knew backups were off"
    );
    assert_eq!(
        (idle.app_writes, idle.session_writes),
        (0, 0),
        "an idle tick with device groups on takes no app- or session-storage writer"
    );

    // Keeping a recovery key configures backups: the next worker turn sees
    // the change and wakes history dispatch.
    let count = |operation| startup_stage_snapshot(&idle.runtime, operation).completed;
    let dispatched = count(RuntimeOp::WorkerMaintenanceHistoryDispatch);
    app.account_storage("alice")
        .expect("storage")
        .app_storage()
        .keep_recovery_key(&[7; 32])
        .expect("keep key");
    let ticks = count(RuntimeOp::WorkerMaintenance);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(15)).await;
    tokio::time::resume();
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while count(RuntimeOp::WorkerMaintenance) == ticks
            || count(RuntimeOp::WorkerMaintenanceHistoryDispatch) == dispatched
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("a kept recovery key wakes history dispatch");
    assert_eq!(
        count(RuntimeOp::WatchdogMissedWakeHistoryDispatch),
        0,
        "the worker woke it, not the watchdog"
    );
    idle.runtime.shutdown().await;
}

/// Enabling backups while a failed Blossom history transfer is backing off
/// (arming a 1-hour future wall deadline on `Job::HistoryDispatch`) must pull
/// `HistoryDispatch` forward immediately on the next worker turn rather than
/// waiting for the backoff deadline or tripping the watchdog (mdk#2923, mdk#3265).
#[cfg(feature = "test-policy-overrides")]
#[tokio::test(flavor = "current_thread")]
async fn enabling_backups_during_blossom_backoff_wakes_history_dispatch() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = MarmotApp::with_relays_and_config(
        dir.path(),
        vec![],
        crate::MarmotAppConfig::white_noise()
            .with_allow_loopback_relay_endpoints(true)
            .with_open_ranking_provider(None, Vec::new())
            .with_device_groups(true),
    );
    app.account_home()
        .create_account("alice")
        .expect("create alice");

    // Seed an owed history delivery backed off 1 hour into the future so
    // startup `HistoryDispatch` finds backups off AND arms a future wall
    // deadline (`schedule.pending(HistoryDispatch) == true`).
    let now = crate::unix_now_seconds();
    let app_storage = app.account_storage("alice").expect("storage").app_storage();
    app_storage
        .owe_history_delivery("aa", "bb", now)
        .expect("owe delivery");
    let owed = app_storage
        .unsent_history_deliveries()
        .expect("unsent")
        .remove(0);
    app_storage
        .send_history_delivery_by_blossom(&owed, now)
        .expect("mark blossom");
    let owed = app_storage
        .unsent_history_deliveries()
        .expect("unsent")
        .remove(0);
    app_storage
        .defer_blossom_history_delivery(&owed, now + 3_600)
        .expect("defer blossom 1h");
    assert_eq!(
        app_storage
            .history_dispatch_next_at(false)
            .expect("next_at"),
        Some(now + 3_600)
    );

    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.expect("reconcile");
    let count = |operation| startup_stage_snapshot(&runtime, operation).completed;
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while count(RuntimeOp::WorkerMaintenanceHistoryDispatch) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("startup history dispatch runs and arms 1h wall backoff");
    crate::worker_fences::worker_round_trip(&runtime, "alice")
        .await
        .expect("worker settled after startup dispatch");

    // Enable backups without advancing wall time: the next worker turn must
    // see `backup_eligibility_changed()` despite the 1h wall deadline and wake
    // `HistoryDispatch` immediately without waiting for any watchdog tick.
    let dispatched = count(RuntimeOp::WorkerMaintenanceHistoryDispatch);
    app_storage
        .keep_recovery_key(&[7; 32])
        .expect("keep recovery key");
    crate::worker_fences::worker_round_trip(&runtime, "alice")
        .await
        .expect("worker round trip after keeping key");
    timeout(Duration::from_secs(5), async {
        while count(RuntimeOp::WorkerMaintenanceHistoryDispatch) == dispatched {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("enabling backups during Blossom backoff must wake HistoryDispatch immediately");
    assert_eq!(
        count(RuntimeOp::WatchdogMissedWakeHistoryDispatch),
        0,
        "enabling backups during Blossom backoff must wake HistoryDispatch without tripping watchdog"
    );
    runtime.shutdown().await;
}

/// What [`idle_ticks_run_nothing`] saw: history dispatch runs before its
/// three idle ticks, and the writer transactions those ticks took.
struct IdleTicks {
    runtime: MarmotAppRuntime,
    #[cfg_attr(
        not(feature = "test-policy-overrides"),
        expect(
            dead_code,
            reason = "only the device-groups variant reads it, and it needs the feature"
        )
    )]
    dispatched_at_startup: u64,
    app_writes: u64,
    session_writes: u64,
}

/// [`MarmotApp::with_relays`]'s relayless app with device groups explicitly
/// off: their passes keep session maintenance owed every 15 s, so tests of
/// when maintenance runs without them say so (mdk#3265).
fn relayless_app_without_device_groups(root: &std::path::Path) -> MarmotApp {
    MarmotApp::with_relays_and_config(
        root,
        vec![],
        crate::MarmotAppConfig::white_noise()
            .with_allow_loopback_relay_endpoints(true)
            .with_open_ranking_provider(None, Vec::new())
            .with_device_groups(false),
    )
}

/// Runs a fresh account's worker until its startup work settles, then checks
/// three idle ticks run no job, spawn no housekeeping and miss no wake.
async fn idle_ticks_run_nothing(app: MarmotApp) -> IdleTicks {
    app.account_home()
        .create_account("alice")
        .expect("create alice");
    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.accounts().reconcile().await.expect("alice starts");
    let runtime = &runtime;
    let count = |operation| startup_stage_snapshot(runtime, operation).completed;
    let passes = || {
        (
            count(RuntimeOp::WorkerAttachmentPass),
            count(RuntimeOp::WorkerPresentationPass),
        )
    };
    // Waits, without a fixed real-time window, until the passes the last
    // tick set due have run (`target`) and no pass or blocking-pool
    // housekeeping is still in flight. A timeout fails the test.
    let settle = |target: (u64, u64)| async move {
        timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
            loop {
                let (attachment, presentation) = passes();
                let in_flight = [
                    RuntimeOp::WorkerAttachmentPass,
                    RuntimeOp::WorkerPresentationPass,
                    RuntimeOp::WorkerMaintenanceHousekeepingBatch,
                    RuntimeOp::WorkerMediaSweep,
                    RuntimeOp::WorkerUploadPromotion,
                ]
                .into_iter()
                .any(|operation| startup_stage_snapshot(runtime, operation).in_flight > 0);
                if attachment >= target.0 && presentation >= target.1 && !in_flight {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the tick's passes and housekeeping finish");
    };
    let tick = async move || {
        let ticks = count(RuntimeOp::WorkerMaintenance);
        let (attachment, presentation) = passes();
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(15)).await;
        tokio::time::resume();
        timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
            while count(RuntimeOp::WorkerMaintenance) == ticks {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("an idle tick completes");
        // Idle ticks set no pass due (mdk#2923 step B): wait only for
        // whatever is in flight.
        settle((attachment, presentation)).await;
    };
    // The first tick fires on entry, and the worker runs every scheduled job
    // once as it opens, session maintenance included (mdk#3265): let them,
    // their passes and the blocking work they spawn all finish.
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while count(RuntimeOp::WorkerMaintenance) == 0
            || count(RuntimeOp::WorkerMaintenanceDue) == 0
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the first maintenance tick and session maintenance complete");
    settle((1, 1)).await;
    const COUNTED: [RuntimeOp; 15] = [
        RuntimeOp::WorkerMaintenance,
        RuntimeOp::StorageWriteBegin,
        RuntimeOp::WorkerMaintenanceHousekeepingBatch,
        RuntimeOp::WorkerMediaSweep,
        RuntimeOp::WorkerUploadPromotion,
        RuntimeOp::WorkerAttachmentPass,
        RuntimeOp::WorkerPresentationPass,
        RuntimeOp::StorageSessionWriteBegin,
        RuntimeOp::WatchdogMissedWakeRecovery,
        RuntimeOp::WatchdogMissedWakePostJoin,
        RuntimeOp::WorkerMaintenancePostJoin,
        RuntimeOp::WorkerMaintenanceRecovery,
        RuntimeOp::WatchdogMissedWakeAttachmentPass,
        RuntimeOp::WatchdogMissedWakeAvatarPass,
        RuntimeOp::WatchdogMissedWakePresentationPass,
    ];
    let snapshot = || COUNTED.map(count);
    // Settle ticks until four in a row run no pass and no housekeeping:
    // startup work can still be finishing. The attachment pass polls while
    // its startup sweep or promotion runs, and those finish in real time, so
    // under load the last poll can come a tick after them; session
    // maintenance's first run wakes the passes too (mdk#3265); and each
    // attachment pass wakes housekeeping.
    let activity = || (passes(), count(RuntimeOp::WorkerMaintenanceCompaction));
    let mut quiet = 0;
    for _ in 0..20 {
        let before = activity();
        tick().await;
        quiet = if activity() == before { quiet + 1 } else { 0 };
        if quiet == 4 {
            break;
        }
    }
    assert_eq!(quiet, 4, "startup passes settle");
    let before = snapshot();
    // Every job the tick used to run, and every watchdog counter. Session
    // maintenance is checked on its own below: this account has no relays,
    // so it owes a KeyPackage it cannot publish (mdk#3265).
    let maintenance_before = count(RuntimeOp::WorkerMaintenanceDue);
    let moved: Vec<RuntimeOp> = [
        RuntimeOp::WorkerMaintenanceContentBackfill,
        RuntimeOp::WorkerMaintenanceLegacyPromotion,
        RuntimeOp::WorkerMaintenanceCompaction,
        RuntimeOp::WorkerMaintenanceKeyPackageCatchUp,
        RuntimeOp::WorkerMaintenancePush,
        RuntimeOp::WorkerMaintenanceHistoryDispatch,
    ]
    .into_iter()
    .chain(
        RuntimeOp::ALL
            .iter()
            .copied()
            .filter(|operation| operation.as_str().starts_with("watchdog_missed_wake_")),
    )
    .collect();
    let account_id_hex = app
        .account_home()
        .account("alice")
        .expect("alice")
        .account_id_hex;
    let housekeeping_runs = || {
        account_worker::HOUSEKEEPING_RUNS
            .lock()
            .unwrap()
            .get(&account_id_hex)
            .cloned()
            .unwrap_or_default()
    };
    let runs_before = housekeeping_runs().len();
    let moved_before: Vec<u64> = moved.iter().map(|operation| count(*operation)).collect();
    let dispatched_at_startup = count(RuntimeOp::WorkerMaintenanceHistoryDispatch);
    for _ in 0..3 {
        tick().await;
    }
    let after = snapshot();
    let delta = |index: usize| after[index] - before[index];
    let moved_ran: Vec<(&str, u64)> = moved
        .iter()
        .zip(&moved_before)
        .map(|(operation, before)| (operation.as_str(), count(*operation) - before))
        .filter(|(_, ran)| *ran > 0)
        .collect();
    assert_eq!(
        moved_ran,
        Vec::<(&str, u64)>::new(),
        "an idle tick runs none of the jobs it used to, and misses no wake; \
         housekeeping runs in the window (trigger, held and real times): {:#?}",
        &housekeeping_runs()[runs_before..]
    );
    assert_eq!(delta(0), 3, "three idle ticks ran");
    // From the first tick on, warm-up included: no job missed a wake.
    let missed_from_start: Vec<(&str, u64)> = RuntimeOp::ALL
        .iter()
        .copied()
        .filter(|operation| operation.as_str().starts_with("watchdog_missed_wake_"))
        .map(|operation| (operation.as_str(), count(operation)))
        .filter(|(_, missed)| *missed > 0)
        .collect();
    assert_eq!(
        missed_from_start,
        Vec::<(&str, u64)>::new(),
        "no missed wake from the first tick"
    );
    // Owed work with no stored time retries once per 15 s, as the tick did,
    // never back to back (mdk#3265).
    assert!(
        count(RuntimeOp::WorkerMaintenanceDue) - maintenance_before <= 3,
        "session maintenance retries at most once per 15 s"
    );
    assert_eq!(delta(2), 0, "nothing owed spawns no housekeeping batch");
    assert_eq!(
        (delta(8), delta(9)),
        (0, 0),
        "the watchdog found no missed wake"
    );
    assert_eq!(
        [12, 13, 14].map(delta),
        [0, 0, 0],
        "the watchdog found no missed pass"
    );
    assert_eq!(delta(10), 0, "no post-join work, so post-join rests");
    // With no relays the replay generation never authorizes, so recovery
    // keeps its 15 s cadence; since mdk#3238 a repeat pass writes nothing.
    assert_eq!(delta(11), 3, "recovery still runs once per tick offline");
    assert_eq!(delta(3), 0, "nothing deleted spawns no media sweep");
    assert_eq!(delta(4), 0, "no staged upload spawns no promotion");
    // The passes run on their own wakes and deadlines, and an idle account
    // has none due (mdk#2923 step B).
    assert_eq!(delta(5), 0, "an idle tick runs no attachment pass");
    assert_eq!(delta(6), 0, "an idle tick runs no presentation pass");
    IdleTicks {
        runtime: runtime.clone(),
        dispatched_at_startup,
        app_writes: delta(1),
        session_writes: delta(7),
    }
}

/// Continuous wakes on a higher-priority arm of the account worker's biased
/// `select!` (here another account's `small_state_edited` wake on the shared
/// `device_group_wakes` channel) must not starve due scheduled jobs
/// (`ContentBackfill`, `SessionMaintenance`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sustained_higher_priority_wakes_do_not_starve_scheduled_jobs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = relayless_app_without_device_groups(dir.path());
    app.account_home()
        .create_account("alice")
        .expect("create alice");
    let runtime = MarmotAppRuntime::new(app.clone());

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flood_stop = stop.clone();
    let flood_wakes = app.inner.device_group_wakes.clone();
    let flood = tokio::spawn(async move {
        while !flood_stop.load(std::sync::atomic::Ordering::Relaxed) {
            flood_wakes.small_state_edited("other");
            tokio::task::yield_now().await;
        }
    });

    runtime.accounts().reconcile().await.expect("alice starts");
    let count = |operation| startup_stage_snapshot(&runtime, operation).completed;
    let settled = timeout(Duration::from_secs(3), async {
        while count(RuntimeOp::WorkerMaintenanceContentBackfill) == 0
            || count(RuntimeOp::WorkerMaintenanceDue) == 0
        {
            tokio::task::yield_now().await;
        }
    })
    .await;

    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = flood.await;
    runtime.shutdown().await;

    assert!(
        settled.is_ok(),
        "scheduled jobs were starved by sustained higher-priority wakes \
         (content_backfill={}, maintenance_due={})",
        count(RuntimeOp::WorkerMaintenanceContentBackfill),
        count(RuntimeOp::WorkerMaintenanceDue),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_non_worker_open_records_no_startup_stage_spans() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = MarmotApp::with_relays(dir.path(), vec![]);
    app.account_home()
        .create_account("alice")
        .expect("create alice");
    let runtime = MarmotAppRuntime::new(app.clone());

    let client = open_runtime_local_test_client(&app, &runtime, "alice").await;

    for operation in STARTUP_STAGE_OPERATIONS {
        assert_eq!(
            startup_stage_snapshot(&runtime, operation).started,
            0,
            "{}",
            operation.as_str()
        );
    }
    drop(client);
    runtime.shutdown().await;
}

// Pauses the clock, which needs the current-thread runtime.
#[tokio::test(flavor = "current_thread")]
async fn startup_timeout_reports_the_stage_the_worker_was_blocked_in() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = MarmotApp::with_relays(dir.path(), vec![]);
    app.account_home()
        .create_account("alice")
        .expect("create alice");
    let runtime = MarmotAppRuntime::new(app.clone());
    let (reached, proceed) = install_local_open_gate(&app, "alice");
    let manager = runtime.accounts();
    let reconcile = tokio::spawn(async move { manager.reconcile().await });
    wait_for_test_signal(reached, "alice session open").await;

    // Hold the open inside the session step until the ready-wait expires.
    tokio::time::pause();
    tokio::time::advance(APP_RUNTIME_ACCOUNT_READY_WAIT + Duration::from_secs(1)).await;
    tokio::time::resume();
    timeout(Duration::from_secs(5), async {
        while runtime.app_performance_snapshot().account_open.attempts == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the expired ready-wait is recorded while the open is held");
    proceed.send(()).expect("release alice open");

    let stage = AccountStartupStage::SessionOpen;
    let error = reconcile
        .await
        .expect("reconcile task")
        .expect_err("startup timed out");
    assert!(
        matches!(&error, AppError::BlockingTask(message) if message.contains(stage.as_str())),
        "the timeout names the blocked stage: {error:?}"
    );
    // The expired span ends, as a timeout, once the released open moves on.
    wait_for_startup_stages_to_settle(&runtime).await;
    for operation in STARTUP_STAGE_OPERATIONS {
        assert_eq!(
            startup_stage_snapshot(&runtime, operation).timeouts,
            u64::from(operation == stage.operation()),
            "{} timeouts",
            operation.as_str()
        );
    }
    runtime.shutdown().await;
}

// Pauses the clock, which needs the current-thread runtime.
#[tokio::test(flavor = "current_thread")]
async fn a_startup_that_keeps_progressing_outlives_the_ready_wait() {
    // A slow device's first open spends longer in `account_state` than the
    // whole ready-wait, as a fresh database applies every migration (mdk#3145).
    // Another caller runs that open, as the directory's block-list reconcile
    // does while a second device's worker waits on the database's open lock.
    // Each hold is shorter than the wait, and progress comes between them: the
    // migrations, then the session step.
    let hold = APP_RUNTIME_ACCOUNT_READY_WAIT * 2 / 3;
    let dir = tempfile::tempdir().expect("tempdir");
    let app = MarmotApp::with_relays(dir.path(), vec![]);
    app.account_home()
        .create_account("alice")
        .expect("create alice");
    let runtime = MarmotAppRuntime::new(app.clone());
    let (state_reached, state_proceed) =
        install_local_open_gate_at(&app, "alice", AccountStartupStage::AccountState);
    let (session_reached, session_proceed) = install_local_open_gate(&app, "alice");
    let manager = runtime.accounts();
    let reconcile = tokio::spawn(async move { manager.reconcile().await });

    wait_for_test_signal(state_reached, "alice account state").await;
    tokio::time::pause();
    tokio::time::advance(hold).await;
    tokio::task::spawn_blocking({
        let app = app.clone();
        move || app.account_storage("alice").map(drop)
    })
    .await
    .expect("open task")
    .expect("another caller opens alice's database");
    tokio::time::advance(hold).await;
    state_proceed.send(()).expect("release the worker's open");
    wait_for_test_signal(session_reached, "alice session open").await;
    tokio::time::advance(hold).await;
    session_proceed.send(()).expect("release the session open");
    tokio::time::resume();

    if let Err(error) = reconcile.await.expect("reconcile task") {
        panic!("a startup that never stalled for the ready-wait failed: {error:?}");
    }
    wait_for_startup_stages_to_settle(&runtime).await;
    for operation in STARTUP_STAGE_OPERATIONS {
        assert_eq!(
            startup_stage_snapshot(&runtime, operation).timeouts,
            0,
            "{} timeouts",
            operation.as_str()
        );
    }
    runtime.shutdown().await;
}

// Pauses the clock, which needs the current-thread runtime.
#[tokio::test(flavor = "current_thread")]
async fn a_timed_out_open_stays_in_flight_beside_its_replacement() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = MarmotApp::with_relays(dir.path(), vec![]);
    let account = app
        .account_home()
        .create_account("alice")
        .expect("create alice");
    let runtime = MarmotAppRuntime::new(app.clone());
    let manager = runtime.accounts();
    let (reached, proceed) =
        install_local_open_gate_at(&app, "alice", AccountStartupStage::AccountState);
    let first = tokio::spawn({
        let manager = manager.clone();
        async move { manager.reconcile().await }
    });
    wait_for_test_signal(reached, "alice account state").await;

    // The first open holds the account-state lock past its ready-wait and
    // past the shutdown wait, so its worker is aborted mid-open.
    tokio::time::pause();
    tokio::time::advance(APP_RUNTIME_ACCOUNT_READY_WAIT + Duration::from_secs(1)).await;
    let error = first
        .await
        .expect("first reconcile task")
        .expect_err("first startup timed out");
    assert!(
        matches!(&error, AppError::BlockingTask(message) if message.contains("account_state")),
        "the timeout names the blocked stage: {error:?}"
    );
    tokio::time::advance(APP_RUNTIME_ACCOUNT_SHUTDOWN_WAIT + Duration::from_secs(1)).await;
    tokio::time::resume();
    let replacement = tokio::spawn({
        let manager = manager.clone();
        let account_id = account.account_id_hex.clone();
        async move { manager.reconcile_for_account(&account_id).await }
    });

    // The replacement waits behind the aborted worker's open.
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while startup_stage_snapshot(&runtime, RuntimeOp::AccountStartupAccountState).in_flight < 2
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("both opens are in the account-state stage");

    proceed.send(()).expect("release the first open");
    // Released, the first open races its replacement for the session claim.
    let replaced = replacement.await.expect("replacement reconcile task");
    assert!(
        matches!(replaced, Ok(()) | Err(AppError::AccountSessionBusy)),
        "{replaced:?}"
    );
    wait_for_startup_stages_to_settle(&runtime).await;
    let account_state = startup_stage_snapshot(&runtime, RuntimeOp::AccountStartupAccountState);
    assert_eq!(
        (
            account_state.started,
            account_state.timeouts,
            account_state.successes,
        ),
        (2, 1, 1),
        "the first open's span ends as its timeout, the replacement's as a success"
    );
    for operation in STARTUP_STAGE_OPERATIONS {
        let stage = startup_stage_snapshot(&runtime, operation);
        assert_eq!(stage.started, stage.completed, "{}", operation.as_str());
    }
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_account_startup_preserves_ready_sibling() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = marmot_account::AccountHome::open(dir.path());
    let alice = home.create_account("alice").expect("create alice");
    let bob = home.create_account("bob").expect("create bob");
    let app = MarmotApp::with_relays(dir.path(), vec![]);
    let runtime = MarmotAppRuntime::new(app.clone());
    let alice_client = open_runtime_local_test_client(&app, &runtime, "alice").await;
    let (alice_reached, alice_proceed) = install_local_open_gate(&app, "alice");
    let (bob_reached, bob_proceed) = install_local_open_gate(&app, "bob");

    let manager = runtime.accounts();
    let starting = manager.clone();
    let reconcile = tokio::spawn(async move { starting.reconcile().await });
    let ((), ()) = tokio::join!(
        wait_for_test_signal(alice_reached, "alice open"),
        wait_for_test_signal(bob_reached, "bob open"),
    );
    bob_proceed.send(()).expect("release healthy bob");
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        loop {
            if manager.workers.lock().await[&bob.account_id_hex].ready {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("Bob becomes ready while Alice still waits");
    let bob_commands = timeout(Duration::from_secs(5), manager.worker_commands("bob"))
        .await
        .expect("Bob must not wait for Alice's lifecycle transaction")
        .expect("Bob serves commands");
    alice_proceed.send(()).expect("release failing alice");
    assert!(matches!(
        reconcile.await.expect("reconcile task"),
        Err(AppError::AccountSessionBusy)
    ));

    let workers = manager.workers.lock().await;
    assert!(!workers.contains_key(&alice.account_id_hex));
    assert!(workers[&bob.account_id_hex].ready);
    drop(workers);
    let bob_after = manager
        .worker_commands("bob")
        .await
        .expect("bob remains usable");
    assert!(bob_after.same_channel(&bob_commands));
    drop(alice_client);
    runtime.shutdown().await;
}

/// An account that cannot start fails `start`, but holds back no work that
/// concerns the whole runtime.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn start_does_runtime_wide_work_when_an_account_fails() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = MarmotApp::with_relays(dir.path(), vec![]);
    app.account_home()
        .create_account("alice")
        .expect("create alice");
    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.set_usage_diagnostics_consent(true).unwrap();
    let alice_client = open_runtime_local_test_client(&app, &runtime, "alice").await;

    assert!(matches!(
        runtime.start().await,
        Err(AppError::AccountSessionBusy)
    ));

    assert!(runtime.shared.lifecycle().is_running());
    assert!(
        runtime.shared.product_worker.lock().unwrap().is_some(),
        "product statistics are delivered"
    );
    assert!(
        runtime.initial_directory_sync.lock().await.is_some(),
        "the first directory sync is scheduled"
    );
    drop(alice_client);
    runtime.shutdown().await;
}

/// A generated setup that cannot be read fails `start`, but the other accounts
/// start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn start_brings_up_the_others_when_a_generated_setup_is_unreadable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = MarmotApp::with_relays(dir.path(), vec![]);
    let home = app.account_home();
    home.create_account("alice").expect("create alice");
    let broken = home.create_account("broken").expect("create broken");
    let setup_state = dir
        .path()
        .join("accounts")
        .join(&broken.label)
        .join(".account-setup.json");
    fs_private::write_private(&setup_state, b"{").expect("damage the setup state");
    let runtime = MarmotAppRuntime::new(app.clone());

    assert!(matches!(
        runtime.start().await,
        Err(AppError::AccountHome(_))
    ));

    runtime
        .accounts()
        .worker_commands("alice")
        .await
        .expect("alice serves commands");
    assert!(
        runtime.initial_directory_sync.lock().await.is_some(),
        "the first directory sync is scheduled"
    );
    runtime.shutdown().await;
}

/// Shutdown ends the directory worker once. A start that is still waiting for
/// an account leaves no second one behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_overtaken_by_shutdown_leaves_no_directory_worker() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = MarmotApp::with_relays(dir.path(), vec![]);
    app.account_home()
        .create_account("alice")
        .expect("create alice");
    let runtime = MarmotAppRuntime::new(app.clone());
    let (reached, proceed) = install_local_open_gate(&app, "alice");
    let past_directory_sync =
        runtime.stall_shutdown_for_test(ShutdownTestPhase::InitialDirectorySync);

    let starting = tokio::spawn({
        let runtime = runtime.clone();
        async move { runtime.start().await }
    });
    wait_for_test_signal(reached, "alice open").await;
    let stopping = tokio::spawn({
        let runtime = runtime.clone();
        async move { runtime.shutdown().await }
    });
    past_directory_sync.wait_until_entered().await;
    proceed.send(()).expect("release alice");
    let _ = starting.await.expect("start task");

    assert!(app.directory().take_sync_worker().is_none());
    past_directory_sync.release();
    stopping.await.expect("shutdown task");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_worker_startup_is_suppressed_until_explicit_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = MarmotApp::with_relays(dir.path(), vec![]);
    let alice = app
        .account_home()
        .create_account("alice")
        .expect("create alice");
    let runtime = MarmotAppRuntime::new(app.clone());
    let manager = runtime.accounts();
    let alice_client = open_runtime_local_test_client(&app, &runtime, "alice").await;
    assert!(matches!(
        manager.reconcile().await,
        Err(AppError::AccountSessionBusy)
    ));
    manager
        .startup_retries
        .lock()
        .unwrap()
        .extend_deadline_for_test(&alice.account_id_hex, Duration::from_secs(60));
    assert_eq!(runtime.app_performance_snapshot().account_open.attempts, 1);

    for _ in 0..3 {
        let error = manager
            .worker_commands("alice")
            .await
            .expect_err("retry deferred");
        assert!(matches!(error, AppError::BlockingTask(_)));
        assert!(manager.reconcile().await.is_err());
    }
    assert!(manager.worker_commands_for_setup("alice").await.is_err());
    assert!(manager.media_worker_commands("alice").await.is_err());
    let snapshot = runtime.app_performance_snapshot();
    assert_eq!(
        snapshot.account_open.attempts, 1,
        "cooldown must not spawn more workers"
    );
    let suppressed = snapshot
        .runtime_operations
        .iter()
        .find(|operation| operation.operation == RuntimeOp::AccountStartupRetrySuppressed)
        .expect("suppression operation");
    assert_eq!(suppressed.not_ready, 8);

    app.account_home()
        .create_account("bob")
        .expect("create healthy Bob");
    assert!(
        manager.reconcile().await.is_err(),
        "Alice is still cooling down"
    );
    manager
        .worker_commands("bob")
        .await
        .expect("Bob starts during Alice's cooldown");
    assert_eq!(runtime.app_performance_snapshot().account_open.attempts, 2);

    drop(alice_client);
    manager
        .restart_account(&alice.account_id_hex)
        .await
        .expect("explicit restart");
    assert_eq!(runtime.app_performance_snapshot().account_open.attempts, 3);
    manager
        .worker_commands("alice")
        .await
        .expect("ready fast path");
    assert_eq!(runtime.app_performance_snapshot().account_open.attempts, 3);
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_retry_keeps_backoff_reset_and_reconcile_in_one_transaction() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = MarmotApp::with_relays(dir.path(), vec![]);
    let alice = app
        .account_home()
        .create_account("alice")
        .expect("create alice");
    let runtime = MarmotAppRuntime::new(app.clone());
    let manager = runtime.accounts();
    let alice_client = open_runtime_local_test_client(&app, &runtime, "alice").await;
    manager
        .startup_retries
        .lock()
        .unwrap()
        .fail(alice.account_id_hex.clone(), tokio::time::Instant::now());

    let transaction = manager.worker_transactions.lock().await;
    // A reset before locking lets the first waiter retry. A split transaction
    // lets the last waiter retry between the reset and the targeted open.
    let mut before = std::pin::pin!(manager.reconcile());
    let mut retry = std::pin::pin!(manager.retry_and_reconcile_for_account(&alice.account_id_hex));
    let mut after = std::pin::pin!(manager.reconcile());
    assert!(futures::poll!(&mut before).is_pending());
    assert!(futures::poll!(&mut retry).is_pending());
    assert!(futures::poll!(&mut after).is_pending());
    drop(transaction);

    let (before, retry, after) = tokio::join!(before, retry, after);
    assert!(matches!(retry, Err(AppError::AccountSessionBusy)));
    for result in [before, after] {
        assert!(
            matches!(
                result,
                Err(AppError::BlockingTask(ref message)) if message == "account worker startup retry deferred by backoff"
            ),
            "unexpected global reconcile result: {result:?}"
        );
    }
    assert_eq!(runtime.app_performance_snapshot().account_open.attempts, 1);
    drop(alice_client);
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_out_account_stays_gated_until_explicit_sign_in() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = MarmotApp::with_relays(dir.path(), vec![]);
    let alice = app
        .account_home()
        .create_account("alice")
        .expect("create alice");
    let runtime = MarmotAppRuntime::new(app.clone());
    let manager = runtime.accounts();
    let alice_client = open_runtime_local_test_client(&app, &runtime, "alice").await;
    assert!(matches!(
        manager.reconcile().await,
        Err(AppError::AccountSessionBusy)
    ));
    manager.deactivate_account("alice").await.expect("sign out");
    manager
        .restart_account(&alice.account_id_hex)
        .await
        .expect("signed-out restart is gated");
    assert!(
        !manager
            .workers
            .lock()
            .await
            .contains_key(&alice.account_id_hex)
    );
    assert_eq!(runtime.app_performance_snapshot().account_open.attempts, 1);

    drop(alice_client);
    let signed_in = manager
        .sign_in_account("alice")
        .await
        .expect("explicit sign-in");
    assert!(signed_in.running);
    assert_eq!(runtime.app_performance_snapshot().account_open.attempts, 2);
    runtime.shutdown().await;
}

// Only the reaper deadlines use the paused clock; Bob and Alice open on real time.
#[tokio::test(flavor = "current_thread")]
async fn stuck_worker_reap_does_not_block_a_healthy_account() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = MarmotApp::with_relays(dir.path(), vec![]);
    let alice = app
        .account_home()
        .create_account("alice")
        .expect("create alice");
    let bob = app
        .account_home()
        .create_account("bob")
        .expect("create bob");
    let runtime = MarmotAppRuntime::new(app);
    let manager = runtime.accounts();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let (shutdown, _shutdown_rx) = oneshot::channel();
    let (commands, _receiver) = crate::runtime::test_worker_channel(1);
    manager.workers.lock().await.insert(
        alice.account_id_hex.clone(),
        ManagedAccountWorker {
            ready: false,
            handle: tokio::task::spawn_blocking(move || {
                let _ = release_rx.recv();
            }),
            commands,
            media_admission: Arc::new(Semaphore::new(MEDIA_COMMAND_QUEUE_LIMIT)),
            shutdown,
            unit: Default::default(),
            read_state: Default::default(),
            relay_checks: tokio::sync::watch::channel(Default::default()).1,
            tasks: Default::default(),
            media_audit: crate::media::audit::MediaAuditSink::disabled(),
        },
    );

    let outcome = timeout(Duration::from_secs(12), manager.reconcile()).await;
    let bob_ready = manager
        .workers
        .lock()
        .await
        .get(&bob.account_id_hex)
        .is_some_and(|w| w.ready);
    let error = outcome
        .expect("unrelated cleanup must not hold the global transaction")
        .expect_err("Alice remains fenced while her worker exits");
    assert!(matches!(error, AppError::BlockingTask(_)));
    assert!(
        bob_ready,
        "Bob must start while Alice's cleanup is unfinished"
    );
    tokio::time::pause();
    assert!(
        timeout(Duration::from_secs(1), manager.reconcile())
            .await
            .expect("later reconcile must not wait for Alice's cleanup")
            .is_err()
    );
    let attempts_before_wait = runtime.app_performance_snapshot().account_open.attempts;
    let mut first_lookup = Box::pin(manager.worker_commands("alice"));
    assert!(
        std::future::poll_fn(|cx| std::task::Poll::Ready(first_lookup.as_mut().poll(cx)))
            .await
            .is_pending(),
        "targeted cleanup waits for Alice's reaper deadline"
    );
    tokio::time::advance(
        APP_RUNTIME_ACCOUNT_SHUTDOWN_WAIT
            .saturating_mul(2)
            .saturating_add(Duration::from_secs(1)),
    )
    .await;
    let first_lookup = timeout(Duration::from_secs(5), first_lookup)
        .await
        .expect("reaped lookup completes")
        .expect_err("Alice's old worker still holds the replacement fence");
    assert!(matches!(first_lookup, AppError::BlockingTask(_)));
    manager
        .startup_retries
        .lock()
        .unwrap()
        .extend_deadline_for_test(&alice.account_id_hex, Duration::from_secs(60));
    let second_lookup = timeout(Duration::from_secs(1), manager.worker_commands("alice"))
        .await
        .expect("cleanup timeout enters retry backoff")
        .expect_err("Alice is deferred while cleanup is stuck");
    assert!(matches!(second_lookup, AppError::BlockingTask(_)));
    tokio::time::resume();
    assert_eq!(
        runtime.app_performance_snapshot().account_open.attempts,
        attempts_before_wait,
        "a stuck cleanup must not start a replacement worker"
    );
    release_tx.send(()).expect("release stuck worker");
    manager
        .restart_account(&alice.account_id_hex)
        .await
        .expect("Alice starts after cleanup");
    runtime.shutdown().await;
}

// Only the reaper deadline uses the paused clock. Setup and withdrawal use real time.
#[tokio::test(flavor = "current_thread")]
async fn interrupted_worker_reap_keeps_sign_out_durable() {
    for cancel in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_test_relay_client(relay.clone());
        let alice = app.account_home().create_account("alice").unwrap();
        let runtime = MarmotAppRuntime::new(app.clone());
        runtime.reconcile_accounts().await.unwrap();
        runtime.rotate_key_package("alice").await.unwrap();

        let manager = runtime.accounts();
        let tasks = manager.workers.lock().await[&alice.account_id_hex]
            .tasks
            .clone();
        let (release, held) = oneshot::channel::<()>();
        let task = tasks.spawn(held);
        let stopping = tasks.token();
        {
            let mut sign_out = Box::pin(runtime.sign_out("alice", SignOutOptions::default()));
            timeout(Duration::from_secs(5), async {
                tokio::select! {
                    () = stopping.cancelled() => {},
                    result = &mut sign_out => panic!("sign-out returned before the held worker task drained: {result:?}"),
                }
            })
            .await
            .expect("sign-out reaches worker reaping");
            assert!(
                relay
                    .published_events
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|event| event.kind == 5),
                "the relay accepted the KeyPackage deletion before teardown"
            );
            assert!(
                app.account_home().account("alice").unwrap().signed_out,
                "sign-out is durable while the worker is still reaping"
            );

            if !cancel {
                tokio::time::pause();
                tokio::time::advance(APP_RUNTIME_ACCOUNT_SHUTDOWN_WAIT.saturating_mul(2)).await;
                let outcome = sign_out
                    .await
                    .expect("durable sign-out returns a cleanup report");
                tokio::time::resume();
                assert_eq!(outcome.key_packages_deleted, 1);
                assert!(!outcome.local_cleanup.completed);
                assert_eq!(
                    outcome.local_cleanup.reason.as_deref(),
                    Some("operation failed")
                );
            }
        }

        release.send(()).unwrap();
        task.await.unwrap().unwrap();
        manager
            .reconcile_for_account(&alice.account_id_hex)
            .await
            .unwrap();
        assert!(app.account_home().account("alice").unwrap().signed_out);
        assert!(
            !manager
                .workers
                .lock()
                .await
                .contains_key(&alice.account_id_hex)
        );
        let signed_in = manager.sign_in_account("alice").await.unwrap();
        assert!(signed_in.running && !signed_in.signed_out);
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sign_out_returns_an_error_if_shutdown_preempts_the_intent_write() {
    let dir = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relays(dir.path(), vec![]);
    app.account_home().create_account("alice").unwrap();
    let runtime = MarmotAppRuntime::new(app.clone());
    let manager = runtime.accounts();

    let transaction = manager.worker_transactions.lock().await;
    let mut sign_out = Box::pin(runtime.sign_out(
        "alice",
        SignOutOptions {
            delete_key_packages: false,
        },
    ));
    assert!(futures::poll!(sign_out.as_mut()).is_pending());
    let mut shutdown = Box::pin(manager.shutdown());
    assert!(futures::poll!(shutdown.as_mut()).is_pending());
    drop(transaction);

    assert!(matches!(sign_out.await, Err(AppError::RuntimeStopping)));
    assert!(!app.account_home().account("alice").unwrap().signed_out);
    shutdown.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deactivation_completes_cleanup_after_worker_abort() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = MarmotApp::with_relays(dir.path(), vec![]);
    let alice = app
        .account_home()
        .create_account("alice")
        .expect("create alice");
    let runtime = MarmotAppRuntime::new(app);
    let manager = runtime.accounts();
    let (shutdown, _shutdown_rx) = oneshot::channel();
    let (commands, _commands_rx) = crate::runtime::test_worker_channel(1);
    manager.workers.lock().await.insert(
        alice.account_id_hex.clone(),
        ManagedAccountWorker {
            ready: true,
            handle: tokio::spawn(async {
                std::future::pending::<()>().await;
            }),
            commands,
            media_admission: Arc::new(Semaphore::new(MEDIA_COMMAND_QUEUE_LIMIT)),
            shutdown,
            unit: Default::default(),
            read_state: Default::default(),
            relay_checks: tokio::sync::watch::channel(Default::default()).1,
            tasks: Default::default(),
            media_audit: crate::media::audit::MediaAuditSink::disabled(),
        },
    );

    timeout(Duration::from_secs(8), manager.deactivate_account("alice"))
        .await
        .expect("abort and reaper must finish after the worker's grace period")
        .expect("ordinary slow shutdown must not fail deactivation");
    assert!(manager.resolve("alice").unwrap().signed_out);
    assert!(
        !manager
            .workers
            .lock()
            .await
            .contains_key(&alice.account_id_hex)
    );
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_reconcile_keeps_ready_worker_and_suppresses_failed_account() {
    let dir = tempfile::tempdir().expect("tempdir");
    let alice = marmot_account::AccountHome::open(dir.path())
        .create_account("alice")
        .expect("create alice");
    let bob = marmot_account::AccountHome::open(dir.path())
        .create_account("bob")
        .expect("create bob");
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
    let runtime = MarmotAppRuntime::new(app.clone());
    let alice_client = open_runtime_local_test_client(&app, &runtime, "alice").await;
    let (alice_reached, alice_proceed) = install_local_open_gate(&app, "alice");
    let (bob_reached, bob_proceed) = install_local_open_gate(&app, "bob");

    let accounts_a = runtime.accounts();
    let reconcile_a = tokio::spawn(async move { accounts_a.reconcile().await });
    let ((), ()) = tokio::join!(
        wait_for_test_signal(alice_reached, "alice open result"),
        wait_for_test_signal(bob_reached, "bob open result"),
    );

    let accounts_b = runtime.accounts();
    let bob_commands = accounts_b.workers.lock().await[&bob.account_id_hex]
        .commands
        .clone();
    let mut reconcile_b = std::pin::pin!(accounts_b.reconcile());
    assert!(futures::poll!(&mut reconcile_b).is_pending());

    alice_proceed.send(()).expect("release alice open result");
    bob_proceed.send(()).expect("release bob open result");

    let err_a = reconcile_a
        .await
        .expect("reconcile A task")
        .expect_err("reconcile A should preserve Alice's captured busy error");
    assert!(matches!(err_a, AppError::AccountSessionBusy));
    let err_b = reconcile_b.await.expect_err("Alice is cooling down");
    assert!(
        matches!(err_b, AppError::BlockingTask(message) if message == "account worker startup retry deferred by backoff")
    );
    assert!(
        ready_worker_commands(&accounts_b, &bob.account_id_hex)
            .await
            .same_channel(&bob_commands)
    );
    drop(alice_client);
    runtime
        .accounts()
        .restart_account(&alice.account_id_hex)
        .await
        .expect("explicit retry starts Alice");
    assert!(
        ready_worker_commands(&accounts_b, &bob.account_id_hex)
            .await
            .same_channel(&bob_commands)
    );

    let managed = runtime
        .accounts()
        .managed_accounts()
        .expect("managed accounts");
    let tested = managed
        .iter()
        .filter(|account| account.label == "alice" || account.label == "bob")
        .collect::<Vec<_>>();
    assert_eq!(tested.len(), 2, "both test accounts must remain managed");
    assert!(
        tested.iter().all(|account| account.running),
        "successful reconcile B must retain both running workers"
    );
    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_worker_response_deadline_reports_unknown_completion() {
    let (_respond, response) = tokio::sync::oneshot::channel::<Result<(), AppError>>();
    let error = account_worker_response_with_wait(response, Duration::from_millis(1))
        .await
        .expect_err("an open response channel must not wait forever");
    assert!(matches!(error, AppError::AccountWorkerResponseTimedOut));
}

fn transient_transport_catch_up_failure() -> AccountCatchUpFailure {
    AccountCatchUpFailure::new(
        "runtime catch-up failed: account_transport".into(),
        SyncFailureClassification::new(
            SyncFailureStage::TransportActivation,
            SyncErrorClass::Unknown,
        ),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn catch_up_retries_only_the_worker_with_a_transient_transport_failure() {
    let (flaky_tx, mut flaky_rx) = crate::runtime::test_worker_channel(4);
    let flaky = tokio::spawn(async move {
        let mut attempts = 0;
        while let Some(command) = flaky_rx.recv().await {
            let AccountWorkerCommand::Lifecycle(cmd) = command else {
                panic!("unexpected worker command");
            };
            let LifecycleCommand::CatchUp { respond } = *cmd else {
                panic!("unexpected worker command");
            };
            attempts += 1;
            let result = if attempts == 1 {
                Err(transient_transport_catch_up_failure())
            } else {
                Ok(())
            };
            let _ = respond.send(AccountCatchUpOutcome {
                start_seq: attempts,
                result,
            });
            if attempts == 2 {
                return attempts;
            }
        }
        attempts
    });
    let (healthy_tx, mut healthy_rx) = crate::runtime::test_worker_channel(4);
    let healthy = tokio::spawn(async move {
        let Some(AccountWorkerCommand::Lifecycle(cmd)) = healthy_rx.recv().await else {
            panic!("expected catch-up command");
        };
        let LifecycleCommand::CatchUp { respond } = *cmd else {
            panic!("expected catch-up command");
        };
        let _ = respond.send(AccountCatchUpOutcome {
            start_seq: 3,
            result: Ok(()),
        });
        1
    });

    let earliest_start = catch_up_account_commands_with_retry(
        vec![flaky_tx, healthy_tx],
        Duration::from_secs(1),
        &[Duration::ZERO],
    )
    .await
    .expect("the transient worker should recover");

    assert_eq!(earliest_start, Some(1), "retain the failed attempt's start");
    assert_eq!(flaky.await.unwrap(), 2);
    assert_eq!(healthy.await.unwrap(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn catch_up_returns_after_transient_retry_budget_is_exhausted() {
    let (worker_tx, mut worker_rx) = crate::runtime::test_worker_channel(8);
    let worker = tokio::spawn(async move {
        let mut attempts = 0;
        while let Some(command) = worker_rx.recv().await {
            let AccountWorkerCommand::Lifecycle(cmd) = command else {
                panic!("unexpected worker command");
            };
            let LifecycleCommand::CatchUp { respond } = *cmd else {
                panic!("unexpected worker command");
            };
            attempts += 1;
            let _ = respond.send(AccountCatchUpOutcome {
                start_seq: attempts,
                result: Err(transient_transport_catch_up_failure()),
            });
            if attempts == 3 {
                return attempts;
            }
        }
        attempts
    });

    let error = catch_up_account_commands_with_retry(
        vec![worker_tx],
        Duration::from_secs(1),
        &[Duration::ZERO, Duration::ZERO],
    )
    .await
    .expect_err("a permanently failing worker must still surface its error");

    assert!(matches!(error, AppError::AccountCatchUp(_)));
    assert_eq!(worker.await.unwrap(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn catch_up_does_not_retry_a_closed_worker_response() {
    let (worker_tx, mut worker_rx) = crate::runtime::test_worker_channel(2);
    let worker = tokio::spawn(async move {
        let Some(AccountWorkerCommand::Lifecycle(cmd)) = worker_rx.recv().await else {
            panic!("expected catch-up command");
        };
        let LifecycleCommand::CatchUp { respond } = *cmd else {
            panic!("expected catch-up command");
        };
        drop(respond);

        assert!(
            timeout(Duration::from_secs(5), worker_rx.recv())
                .await
                .expect("closed worker response must not enqueue a retry")
                .is_none(),
            "a closed worker response cannot recover on the same channel"
        );
    });

    let error = catch_up_account_commands_with_retry(
        vec![worker_tx],
        Duration::from_secs(1),
        &[Duration::ZERO],
    )
    .await
    .expect_err("a closed worker response must remain terminal");

    assert!(matches!(error, AppError::TransportClosed));
    worker.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn catch_up_error_from_ready_account_takes_precedence_over_sibling_backoff() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = MarmotApp::with_relays(dir.path(), vec![]);
    let alice = app
        .account_home()
        .create_account("alice")
        .expect("create alice");
    let bob = app
        .account_home()
        .create_account("bob")
        .expect("create bob");
    let runtime = MarmotAppRuntime::new(app);
    let manager = runtime.accounts();
    {
        let mut retries = manager.startup_retries.lock().unwrap();
        retries.fail(alice.account_id_hex.clone(), tokio::time::Instant::now());
        retries.extend_deadline_for_test(&alice.account_id_hex, Duration::from_secs(60));
    }

    let (shutdown, mut shutdown_rx) = oneshot::channel();
    let (commands, mut receiver) = crate::runtime::test_worker_channel(1);
    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                command = receiver.recv() => match command {
                    Some(AccountWorkerCommand::Lifecycle(cmd))
                        if matches!(cmd.as_ref(), LifecycleCommand::CatchUp { .. }) =>
                    {
                        let LifecycleCommand::CatchUp { respond } = *cmd else {
                            unreachable!("checked above");
                        };
                        drop(respond);
                    }
                    Some(_) => panic!("unexpected worker command"),
                    None => break,
                }
            }
        }
    });
    manager.workers.lock().await.insert(
        bob.account_id_hex,
        ManagedAccountWorker {
            ready: true,
            handle,
            commands,
            media_admission: Arc::new(Semaphore::new(MEDIA_COMMAND_QUEUE_LIMIT)),
            shutdown,
            unit: Default::default(),
            read_state: Default::default(),
            relay_checks: tokio::sync::watch::channel(Default::default()).1,
            tasks: Default::default(),
            media_audit: crate::media::audit::MediaAuditSink::disabled(),
        },
    );

    let error = manager
        .catch_up_accounts()
        .await
        .expect_err("Bob's failed catch-up must surface");
    assert!(matches!(error, AppError::TransportClosed));
    runtime.shutdown().await;
}

#[test]
fn key_package_deletion_relay_failures_dedupe_privacy_safe_publish_endpoint_categories() {
    let hostile_summary = "publish failed: https://evil.example/nip42";
    let hostile_reason = "blocked: attacker-controlled suffix at wss://leak.example";
    let transport_error =
        TransportAdapterError::PublishEndpoints(TransportPublishFailure::with_endpoint_failures(
            hostile_summary,
            vec![
                TransportEndpointFailure {
                    pre_send: false,
                    size_class: None,
                    required_pow_difficulty: None,
                    endpoint: TransportEndpoint("wss://relay-a.example".into()),
                    reason: hostile_reason.to_owned(),
                    kind: TransportEndpointFailureKind::TerminalRejected,
                    rejection_category: Some(TransportEndpointRejectionCategory::Blocked),
                },
                TransportEndpointFailure {
                    pre_send: false,
                    size_class: None,
                    required_pow_difficulty: None,
                    endpoint: TransportEndpoint("wss://relay-b.example".into()),
                    reason: hostile_reason.to_owned(),
                    kind: TransportEndpointFailureKind::TerminalRejected,
                    rejection_category: Some(TransportEndpointRejectionCategory::Blocked),
                },
            ],
        ));
    let err = AppError::Transport(transport_error);

    let wipe_reason = wipe_failure_reason(&err);
    assert_eq!(wipe_reason, "relay rejected event (blocked)");
    assert!(!wipe_reason.contains("evil.example"));
    assert!(!wipe_reason.contains("leak.example"));
    assert!(!wipe_reason.contains("attacker-controlled"));
}

// Overflows the event broadcast without yielding so the timeline forwarder
// must recover from lag; only one thread guarantees it cannot drain meanwhile.
#[tokio::test(flavor = "current_thread")]
async fn message_journey_overflow() {
    let root = tempfile::tempdir().unwrap();
    let account = marmot_account::AccountHome::open(root.path())
        .create_account("sender")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app =
        MarmotApp::with_relay(root.path(), "wss://journey.example").with_test_relay_client(relay);
    let mut client = app.client("sender").await.unwrap();
    let group = client
        .create_group("journey", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let runtime = app.runtime();
    let mut timeline = runtime
        .subscribe_timeline_messages(
            "sender",
            TimelineMessageQuery {
                group_id_hex: Some(hex::encode(group.as_slice())),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(timeline.take_snapshot().messages.is_empty());
    let sent = client
        .send(&group, b"recover missed projection")
        .await
        .unwrap();
    for _ in 0..2 {
        let mut observer = runtime.subscribe();
        // No await: the single-thread executor cannot drain the 1024-event ring.
        for _ in 0..2048 {
            runtime
                .events
                .send(MarmotAppEvent::GroupStateUpdated {
                    account_id_hex: account.account_id_hex.clone(),
                    account_label: account.label.clone(),
                    group_id: group.clone(),
                })
                .unwrap();
        }
        assert!(matches!(
            observer.try_recv(),
            Err(broadcast::error::TryRecvError::Lagged(_))
        ));
        let update = tokio::time::timeout(Duration::from_secs(5), timeline.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(update, RuntimeTimelineMessageUpdate::Page { .. }));
        let page = timeline.take_snapshot();
        assert_eq!(
            page.messages.len(),
            1,
            "each gap refreshes authoritative state without duplicates"
        );
        assert_eq!(page.messages[0].message_id_hex, sent.message_ids[0]);
        assert!(page.messages[0].source_message_id_hex.is_some());
    }
    drop(client);
    runtime.shutdown_and_close().await.unwrap();
}

// Overflows the event broadcast without yielding so the chat-list forwarder
// must recover from lag; only one thread guarantees it cannot drain meanwhile.
#[tokio::test(flavor = "current_thread")]
async fn accepted_edit_emits_content_row_and_recovered_snapshot_without_activity() {
    let root = tempfile::tempdir().unwrap();
    let account = AccountHome::open(root.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(root.path(), "wss://test.example")
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("edits", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let group_hex = hex::encode(group.as_slice());
    let storage = app.account_storage("alice").unwrap().app_storage();
    let original = storage_sqlite::StoredAppEvent {
        group_id_hex: group_hex.clone(),
        message_id_hex: "01".repeat(32),
        source_message_id_hex: Some("02".repeat(32)),
        source_epoch: Some(0),
        direction: "received".into(),
        sender: "ee".repeat(32),
        plaintext: "original".into(),
        kind: 9,
        tags: vec![],
        recorded_at: 1,
        received_at: 1,
        origin_commit_id: None,
        moderation_grant: false,
    };
    let update = storage.record_app_event(&original).unwrap();
    app.app_projection_update("alice", update).unwrap();
    let runtime = app.runtime();
    let mut subscription = runtime.subscribe_chat_list("alice", false).await.unwrap();
    let before = subscription
        .snapshot
        .iter()
        .find(|r| r.group_id_hex == group_hex)
        .unwrap()
        .clone();
    let mut edit = original.clone();
    edit.message_id_hex = "03".repeat(32);
    edit.source_message_id_hex = Some("04".repeat(32));
    edit.kind = 1009;
    edit.recorded_at = 2;
    edit.plaintext = "**edited**".into();
    edit.tags = vec![vec!["e".into(), original.message_id_hex.clone()]];
    let update = app
        .app_projection_update("alice", storage.record_app_event(&edit).unwrap())
        .unwrap();
    assert_eq!(
        update.chat_list_trigger,
        ChatListUpdateTrigger::LastMessageContentChanged
    );
    runtime
        .events
        .send(MarmotAppEvent::ProjectionUpdated(RuntimeProjectionUpdate {
            account_id_hex: account.account_id_hex.clone(),
            account_label: "alice".into(),
            update,
        }))
        .unwrap();
    let event = tokio::time::timeout(Duration::from_secs(3), subscription.recv())
        .await
        .unwrap()
        .unwrap();
    let RuntimeChatListUpdate::Row { trigger, row } = event else {
        panic!("expected changed row")
    };
    assert_eq!(trigger, ChatListUpdateTrigger::LastMessageContentChanged);
    assert_eq!(row.last_message.as_ref().unwrap().plaintext, "**edited**");
    assert_eq!(row.unread_count, before.unread_count);
    assert_eq!(
        row.last_message.as_ref().unwrap().message_id_hex,
        before.last_message.as_ref().unwrap().message_id_hex
    );
    assert_eq!(
        row.last_message.as_ref().unwrap().timeline_at,
        before.last_message.as_ref().unwrap().timeline_at
    );
    let recovered = runtime.subscribe_chat_list("alice", false).await.unwrap();
    assert_eq!(
        recovered
            .snapshot
            .iter()
            .find(|r| r.group_id_hex == group_hex)
            .unwrap()
            .last_message,
        row.last_message
    );
    edit.message_id_hex = "05".repeat(32);
    edit.source_message_id_hex = Some("06".repeat(32));
    edit.recorded_at = 3;
    edit.plaintext = "after lag".into();
    let update = app
        .app_projection_update("alice", storage.record_app_event(&edit).unwrap())
        .unwrap();
    let event = MarmotAppEvent::ProjectionUpdated(RuntimeProjectionUpdate {
        account_id_hex: account.account_id_hex,
        account_label: "alice".into(),
        update,
    });
    // No await in this current-thread test: overflow before the subscriber can drain.
    for _ in 0..4096 {
        runtime.events.send(event.clone()).unwrap();
    }
    let recovered_event = tokio::time::timeout(Duration::from_secs(3), subscription.recv())
        .await
        .unwrap()
        .unwrap();
    let RuntimeChatListUpdate::Row {
        trigger,
        row: recovered,
    } = recovered_event
    else {
        panic!("expected row reconciled from lag recovery snapshot");
    };
    assert_eq!(trigger, ChatListUpdateTrigger::SnapshotRefresh);
    assert_eq!(
        recovered.last_message.as_ref().unwrap().plaintext,
        "after lag"
    );
    assert_eq!(recovered.unread_count, before.unread_count);
    let mut older = original.clone();
    older.message_id_hex = "07".repeat(32);
    older.source_message_id_hex = Some("08".repeat(32));
    older.recorded_at = 0;
    app.app_projection_update("alice", storage.record_app_event(&older).unwrap())
        .unwrap();
    let mut older_edit = edit.clone();
    older_edit.message_id_hex = "09".repeat(32);
    older_edit.source_message_id_hex = Some("0a".repeat(32));
    older_edit.tags[0][1] = older.message_id_hex;
    let update = app
        .app_projection_update("alice", storage.record_app_event(&older_edit).unwrap())
        .unwrap();
    assert_eq!(
        update.chat_list_trigger,
        ChatListUpdateTrigger::SnapshotRefresh,
        "older edits do not change the selected preview"
    );
    let mut retract = edit.clone();
    retract.message_id_hex = "0b".repeat(32);
    retract.source_message_id_hex = Some("0c".repeat(32));
    retract.kind = 5;
    retract.tags[0][1] = edit.message_id_hex;
    let update = app
        .app_projection_update("alice", storage.record_app_event(&retract).unwrap())
        .unwrap();
    assert_eq!(
        update.chat_list_trigger,
        ChatListUpdateTrigger::LastMessageContentChanged,
        "retracting the winner changes effective content"
    );
    assert_eq!(
        update
            .chat_list_row
            .unwrap()
            .last_message
            .unwrap()
            .plaintext,
        "**edited**"
    );
    // Catch-up can combine a backfilled message with an edit of the selection.
    // The content-only refinement must preserve the batch's stronger trigger.
    let mut backfill = original.clone();
    backfill.message_id_hex = "0d".repeat(32);
    backfill.source_message_id_hex = Some("0e".repeat(32));
    backfill.recorded_at = 0;
    let backfill_update = storage.record_app_event(&backfill).unwrap();
    let mut batch_edit = original.clone();
    batch_edit.message_id_hex = "0f".repeat(32);
    batch_edit.source_message_id_hex = Some("10".repeat(32));
    batch_edit.kind = 1009;
    batch_edit.recorded_at = 4;
    batch_edit.plaintext = "batch edit".into();
    batch_edit.tags = vec![vec!["e".into(), original.message_id_hex.clone()]];
    let mut batch = storage.record_app_event(&batch_edit).unwrap();
    batch.changes.extend(backfill_update.changes);
    let update = app.app_projection_update("alice", batch).unwrap();
    assert_eq!(
        update.chat_list_trigger,
        ChatListUpdateTrigger::NewLastMessage
    );
    assert_eq!(
        update
            .chat_list_row
            .unwrap()
            .last_message
            .unwrap()
            .plaintext,
        "batch edit"
    );
    let update = app
        .invalidate_timeline_source_message(
            "alice",
            original.source_message_id_hex.as_ref().unwrap(),
            "losing branch",
        )
        .unwrap()
        .unwrap();
    assert_ne!(
        update.chat_list_trigger,
        ChatListUpdateTrigger::LastMessageContentChanged,
        "invalidation can replace the selected message"
    );
    runtime.shutdown_and_close().await.unwrap();
}

#[test]
fn recovery_preserves_persisted_authority_after_reopen() {
    use cgka_traits::app_event::{AppMessageAuthority, MARMOT_APP_EVENT_KIND_REVIEW};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("authority.sqlite");
    let key = storage_sqlite::SqlCipherKey::raw([0x58; 32]);
    let evidence = [
        None,
        Some(AppMessageAuthority {
            source_context: [42; 32],
            moderation_grant: true,
        }),
        Some(AppMessageAuthority {
            source_context: [43; 32],
            moderation_grant: false,
        }),
        None,
    ];
    let storage = storage_sqlite::SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    for (index, authority) in evidence.into_iter().enumerate() {
        let event = storage_sqlite::StoredAppEvent {
            group_id_hex: "aa".into(),
            message_id_hex: format!("{index:064x}"),
            source_message_id_hex: Some(format!("{:064x}", index + 100)),
            source_epoch: Some(7),
            direction: "received".into(),
            sender: "ab".repeat(32),
            plaintext: String::new(),
            kind: MARMOT_APP_EVENT_KIND_REVIEW,
            tags: vec![],
            recorded_at: index as u64,
            received_at: index as u64,
            origin_commit_id: None,
            moderation_grant: index == 3,
        };
        if index == 3 {
            // Legacy grants alone are not reconstructed as source evidence.
            storage.app_storage().record_app_event(&event).unwrap();
        } else {
            storage
                .app_storage()
                .record_app_event_with_source(&event, None, authority)
                .unwrap();
        }
    }
    storage.close().unwrap();
    let storage = storage_sqlite::SqliteAccountStorage::open_encrypted(&path, &key)
        .unwrap()
        .app_storage();
    let rows = storage
        .app_messages(storage_sqlite::StoredAppMessageQuery {
            group_id_hex: Some("aa".into()),
            kinds: None,
            limit: Some(4),
        })
        .unwrap();
    assert_eq!(rows.len(), 4);
    for (row, authority) in rows.into_iter().zip(evidence) {
        assert_eq!(row.authority, authority);
        assert_eq!(
            storage
                .app_message("aa", &row.message_id_hex)
                .unwrap()
                .unwrap()
                .authority,
            authority
        );
        let record = crate::conversions::app_message_record_from_stored(row);
        let record: AppMessageRecord =
            serde_json::from_value(serde_json::to_value(record).unwrap()).unwrap();
        let update =
            received_message_update_from_record("account", "alice", record, &HashMap::new())
                .unwrap();
        let RuntimeMessageUpdate::Message(received) = update;
        assert_eq!(received.message.source_epoch, 7);
        assert_eq!(received.message.authority, authority);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn system_reactions_update_live_timeline_through_existing_commands() {
    use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_GROUP_SYSTEM, group_system_event_material};
    use cgka_traits::engine::{GroupEvent, GroupStateChange};
    let root = tempfile::tempdir().unwrap();
    let account = AccountHome::open(root.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(root.path(), "wss://test.example")
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("system reactions", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let actor = cgka_traits::MemberId::new(hex::decode(&account.account_id_hex).unwrap());
    let change = GroupStateChange::GroupRenamed {
        name: "renamed".into(),
        previous_name: Some("system reactions".into()),
    };
    let material = group_system_event_material(&group, 0, Some(&actor), &change).unwrap();
    let event = GroupEvent::GroupStateChanged {
        group_id: group.clone(),
        epoch: cgka_traits::EpochId(0),
        actor: Some(actor),
        change,
        origin_commit_id: None,
    };
    assert_eq!(
        client
            .project_group_system_rows(std::slice::from_ref(&event), 1)
            .len(),
        1
    );
    // Deliberately replay the same authenticated change. The snapshot and
    // final history assertions below must still see exactly one original row.
    client.project_group_system_rows(&[event], 1);
    drop(client);
    let runtime = app.runtime();
    let mut timeline = runtime
        .subscribe_timeline_messages(
            "alice",
            TimelineMessageQuery {
                group_id_hex: Some(material.group_id_hex.clone()),
                pagination: storage_sqlite::TimelinePagination {
                    limit: Some(1),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let baseline = timeline.take_snapshot();
    assert_eq!(baseline.messages.len(), 1);
    assert_eq!(baseline.messages[0].message_id_hex, material.message_id_hex);
    assert_eq!(
        baseline.messages[0].kind,
        MARMOT_APP_EVENT_KIND_GROUP_SYSTEM
    );
    let first = runtime
        .react_to_message("alice", &group, &material.message_id_hex, "👍")
        .await
        .unwrap();
    let duplicate = runtime
        .react_to_message("alice", &group, &material.message_id_hex, "👍")
        .await
        .unwrap();
    assert_eq!(first.message_ids, duplicate.message_ids);
    assert_eq!(duplicate.published, 0);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            timeline.recv().await.expect("live reaction update");
            let page = timeline.take_snapshot();
            assert_eq!(page.messages.len(), 1);
            if !page.messages[0].reactions.user_reactions.is_empty() {
                let mut row = page.messages[0].clone();
                assert_eq!(row.reactions.user_reactions.len(), 1);
                assert_eq!(
                    row.reactions.user_reactions[0].target_message_id_hex,
                    material.message_id_hex
                );
                row.reactions = baseline.messages[0].reactions.clone();
                assert_eq!(row, baseline.messages[0]);
                break;
            }
        }
    })
    .await
    .unwrap();
    runtime
        .unreact_from_message("alice", &group, &material.message_id_hex)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            timeline.recv().await.expect("live reaction removal");
            let page = timeline.take_snapshot();
            if page.messages[0].reactions.user_reactions.is_empty() {
                assert_eq!(page.messages, baseline.messages);
                break;
            }
        }
    })
    .await
    .unwrap();
    // The only transmitted application intents are kind 7 and kind 5. The
    // kind-1210 target remains the one locally synthesized row with no source.
    let records = app.messages("alice").unwrap();
    let system = records
        .iter()
        .filter(|r| r.kind == MARMOT_APP_EVENT_KIND_GROUP_SYSTEM)
        .collect::<Vec<_>>();
    assert_eq!(system.len(), 1);
    assert_eq!(system[0].direction, "system");
    assert!(baseline.messages[0].source_message_id_hex.is_none());
    let mut sent_kinds = records
        .iter()
        .filter(|r| r.direction == "sent")
        .map(|r| r.kind)
        .collect::<Vec<_>>();
    sent_kinds.sort_unstable();
    assert_eq!(sent_kinds, [5, 7]);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deletion_provenance_only_change_wakes_chat_list_subscribers() {
    let (tx, mut rx) = mpsc::channel(2);
    let mut row = chat_list_test_row("group", "title");
    row.last_message = Some(crate::ChatListMessagePreview {
        retention_seconds: None,
        retention_expires_at: None,
        group_system: None,
        message_id_hex: "message".into(),
        sender: "author".into(),
        sender_display_name: None,
        plaintext: String::new(),
        tags: Vec::new(),
        kind: 9,
        timeline_at: 1,
        deleted: true,
        deletion_source: crate::DeletionSource::Author,
        attachment_kind: None,
        attachment_count: 0,
        delivery_state: crate::ChatListMessageDeliveryState::NotApplicable,
        media_json: None,
    });
    let mut fingerprints =
        HashMap::from([(row.group_id_hex.clone(), chat_list_row_fingerprint(&row))]);
    row.last_message.as_mut().unwrap().deletion_source = crate::DeletionSource::Admin;
    assert!(
        reconcile_chat_list_snapshot(
            &tx,
            &mut fingerprints,
            ChatListUpdateTrigger::SnapshotRefresh,
            vec![row.clone()]
        )
        .await
    );
    assert!(
        matches!(rx.recv().await, Some(RuntimeChatListUpdate::Row { row, .. }) if row.last_message.as_ref().unwrap().deletion_source == crate::DeletionSource::Admin)
    );
    assert!(
        reconcile_chat_list_snapshot(
            &tx,
            &mut fingerprints,
            ChatListUpdateTrigger::SnapshotRefresh,
            vec![row]
        )
        .await
    );
    assert!(rx.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chat_preview_retention_only_change_wakes_subscribers() {
    let (tx, mut rx) = mpsc::channel(2);
    let mut row = chat_list_test_row("group", "title");
    row.last_message = Some(crate::ChatListMessagePreview {
        group_system: None,
        message_id_hex: "message".to_owned(),
        sender: "author".to_owned(),
        sender_display_name: None,
        plaintext: "hello".to_owned(),
        tags: Vec::new(),
        kind: 9,
        timeline_at: 10,
        retention_seconds: None,
        retention_expires_at: None,
        deleted: false,
        deletion_source: Default::default(),
        attachment_kind: None,
        attachment_count: 0,
        delivery_state: crate::ChatListMessageDeliveryState::Pending,
        media_json: None,
    });
    let mut fingerprints =
        HashMap::from([(row.group_id_hex.clone(), chat_list_row_fingerprint(&row))]);
    let preview = row.last_message.as_mut().unwrap();
    preview.retention_seconds = Some(300);
    preview.retention_expires_at = Some(310);
    assert!(
        reconcile_chat_list_snapshot(
            &tx,
            &mut fingerprints,
            ChatListUpdateTrigger::SnapshotRefresh,
            vec![row.clone()]
        )
        .await
    );
    let Some(RuntimeChatListUpdate::Row { row: updated, .. }) = rx.recv().await else {
        panic!("expected a row update for finalized retention");
    };
    let preview = updated.last_message.as_ref().unwrap();
    assert_eq!(preview.retention_seconds, Some(300));
    assert_eq!(preview.retention_expires_at, Some(310));
    assert!(
        reconcile_chat_list_snapshot(
            &tx,
            &mut fingerprints,
            ChatListUpdateTrigger::SnapshotRefresh,
            vec![row]
        )
        .await
    );
    assert!(rx.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn setup_rollback_keeps_account_and_artifacts_after_publication_intent() {
    let root = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relays(root.path(), vec![]);
    let runtime = app.runtime();
    let accounts = runtime.accounts();
    let home = app.account_home();
    let keys = nostr::prelude::Keys::generate();
    let imported = home
        .import_nostr_account_idempotent(&keys.secret_key().to_secret_hex())
        .unwrap();
    let account = imported.account();
    assert!(app.mark_key_package_cutover_replacement_pending(&account.label));

    // The failing attempt observed local-only setup before another attempt
    // recorded publication intent. Neither attempt needs to contact a relay.
    assert_eq!(
        home.account_setup_state(&account.label)
            .unwrap()
            .unwrap()
            .phase,
        AccountSetupPhase::LocalStateCreated
    );
    accounts
        .mark_bootstrap_publication_started(&account.label)
        .unwrap();
    let failure =
        accounts.rollback_import_after_setup_failure::<()>(account, AppError::MissingDefaultRelays);
    runtime.shutdown().await;

    assert!(matches!(failure, Err(AppError::MissingDefaultRelays)));
    assert!(app.key_package_cutover_replacement_pending(&account.label));
    let reopened = AccountHome::open(root.path());
    assert_eq!(reopened.account(&account.label).unwrap(), *account);
    assert_eq!(
        reopened
            .account_setup_state(&account.label)
            .unwrap()
            .unwrap()
            .phase,
        AccountSetupPhase::BootstrapPublicationStarted
    );
    assert_eq!(
        reopened
            .load_signing_keys(&account.label)
            .unwrap()
            .public_key(),
        keys.public_key()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn setup_rollback_removes_unpublished_account_and_artifacts() {
    let root = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relays(root.path(), vec![]);
    let runtime = app.runtime();
    let account = app.account_home().create_nostr_account_for_setup().unwrap();
    assert!(app.mark_key_package_cutover_replacement_pending(&account.label));

    let failure = runtime
        .accounts()
        .rollback_import_after_setup_failure::<()>(&account, AppError::MissingDefaultRelays);
    runtime.shutdown().await;

    assert!(matches!(failure, Err(AppError::MissingDefaultRelays)));
    assert!(!app.key_package_cutover_replacement_pending(&account.label));
    assert!(matches!(
        AccountHome::open(root.path()).account(&account.label),
        Err(AccountHomeError::UnknownAccount(label)) if label == account.label
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn setup_rollback_waiting_for_readiness_does_not_block_external_storage_open() {
    use std::sync::mpsc::channel;

    let root = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relays(root.path(), vec![]);
    let runtime = app.runtime();
    let accounts = runtime.accounts();
    let home = app.account_home();
    let account = home.create_nostr_account_for_setup().unwrap();
    let external = home
        .add_external_signer_account(&nostr::prelude::Keys::generate().public_key().to_hex())
        .unwrap();

    let (opened_while_ready_held, rollback) = std::thread::scope(|scope| {
        let preparation = app.account_context(&account.label).preparation.clone();
        let ready = preparation.lock();
        let (requested, wait_requested) = channel();
        let rollback = scope.spawn(|| {
            crate::ACCOUNT_CACHE_EVICTION_LOCK_REQUESTED.set(Some(requested));
            accounts
                .rollback_import_after_setup_failure::<()>(&account, AppError::MissingDefaultRelays)
        });
        wait_requested.recv_timeout(Duration::from_secs(5)).unwrap();

        // Simulate ensure_account_state's lock order by holding readiness
        // while storage opens for a different label. Release readiness even
        // if the open times out so both threads can be joined.
        let (opened, wait_opened) = channel();
        let opening = &app;
        let storage = scope.spawn(move || {
            let _ = opened.send(opening.account_storage(&external.label));
        });
        let result = wait_opened.recv_timeout(Duration::from_secs(5));
        drop(ready);
        storage.join().unwrap();
        (result, rollback.join().unwrap())
    });
    runtime.shutdown().await;

    assert!(
        opened_while_ready_held
            .expect("external storage open waited on rollback while rollback waited on readiness")
            .unwrap()
            .was_created_empty()
            .unwrap()
    );
    assert!(matches!(rollback, Err(AppError::MissingDefaultRelays)));
    assert!(matches!(
        home.account(&account.label),
        Err(AccountHomeError::UnknownAccount(label)) if label == account.label
    ));
}

#[test]
fn generated_setup_profile_adopts_a_selected_profile_only_before_local_readiness() {
    let account_id_hex = "11".repeat(32);
    let pseudonym = default_profile_pseudonym(&account_id_hex);
    let selected = || {
        Some(UserProfileMetadata {
            name: Some("Chosen Heron".into()),
            ..UserProfileMetadata::default()
        })
    };
    let cached = || {
        Some(UserProfileMetadata {
            name: Some("Cached".into()),
            created_at: 7,
            ..UserProfileMetadata::default()
        })
    };

    let (profile, store) = generated_setup_profile(
        &account_id_hex,
        AccountSetupPhase::LocalStateCreated,
        cached(),
        selected(),
        42,
    );
    assert_eq!(profile.name.as_deref(), Some("Chosen Heron"));
    assert_eq!(profile.created_at, 42);
    assert!(store);

    for phase in [
        AccountSetupPhase::LocalReady,
        AccountSetupPhase::BootstrapPublicationStarted,
        AccountSetupPhase::BootstrapPublicationConfirmed,
    ] {
        let (profile, store) =
            generated_setup_profile(&account_id_hex, phase, cached(), selected(), 42);
        assert_eq!(profile.name.as_deref(), Some("Cached"), "{phase:?}");
        assert!(!store, "{phase:?}");

        // A running bootstrap that found no cached profile captured the same
        // key-derived fallback, so a retry must report that, not its input.
        let (profile, store) =
            generated_setup_profile(&account_id_hex, phase, None, selected(), 42);
        assert_eq!(
            profile.name.as_deref(),
            Some(pseudonym.as_str()),
            "{phase:?}"
        );
        assert!(store, "{phase:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abandoned_invite_decline_does_not_leave_the_group() {
    let dir = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let bob = home.create_account("bob").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(relay.clone());
    remember_test_member_inbox(&app, &bob.account_id_hex, "wss://relay.example");
    let plane = transport_nostr::MarmotRelayPlane::new(None, relay);
    let group = {
        let mut alice = app
            .client_with_relay_plane("alice", &plane, None)
            .await
            .unwrap();
        let mut bob_client = app
            .client_with_relay_plane("bob", &plane, None)
            .await
            .unwrap();
        bob_client.sync().await.unwrap();
        let group = alice
            .create_group("Invite", &[&bob.account_id_hex])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        assert!(
            bob_client
                .sync()
                .await
                .unwrap()
                .joined_groups
                .contains(&group)
        );
        group
    };
    let id = hex::encode(group.as_slice());
    assert!(app.group("bob", &id).unwrap().unwrap().pending_confirmation);

    let runtime = MarmotAppRuntime::new(app.clone());
    let commands = runtime.accounts().worker_commands("bob").await.unwrap();
    // Startup hydration defers declines but runs accepts immediately; the
    // incident ordering needs the steady-state worker's FIFO.
    runtime.catch_up_accounts().await.unwrap();
    let (respond, response) = oneshot::channel();
    drop(response);
    commands
        .send(
            GroupCommand::DeclineGroupInvite {
                group_id: group.clone(),
                respond,
            }
            .into(),
        )
        .await
        .unwrap();

    // A caller that gave up on that decline accepts instead. The accept is
    // queued behind the abandoned decline, which must not leave the group.
    let accepted = runtime
        .accept_group_invite("bob", &group)
        .await
        .expect("an abandoned decline must not consume the pending invite");
    assert!(!accepted.pending_confirmation);
    assert_eq!(accepted.self_membership, crate::SelfMembership::Member);
    runtime.shutdown_and_close().await.unwrap();
}

/// Dropping any of the six runtime subscription handles must terminate its
/// background forwarding task promptly without waiting for another event or
/// runtime shutdown (mdk#3801).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_each_subscription_terminates_its_background_task() {
    let dir = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app =
        MarmotApp::with_relay(dir.path(), "wss://relay.example").with_test_relay_client(relay);
    let runtime = MarmotAppRuntime::new(app);
    runtime.reconcile_accounts().await.unwrap();
    let group_id = runtime
        .create_group("alice", "sub leak check", &[], None)
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let group_id_hex = hex::encode(group_id.as_slice());

    async fn wait_for_receiver_count(runtime: &MarmotAppRuntime, expected: usize, label: &str) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while runtime.events.receiver_count() != expected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "{label} leaked its broadcast receiver: expected {expected}, still {}",
                runtime.events.receiver_count()
            )
        });
    }

    let baseline = runtime.events.receiver_count();

    let sub = runtime
        .subscribe_messages("alice", AppMessageQuery::default())
        .await
        .unwrap();
    assert_eq!(runtime.events.receiver_count(), baseline + 1);
    drop(sub);
    wait_for_receiver_count(&runtime, baseline, "subscribe_messages").await;

    let sub = runtime
        .subscribe_timeline_messages("alice", TimelineMessageQuery::default())
        .await
        .unwrap();
    assert_eq!(runtime.events.receiver_count(), baseline + 1);
    drop(sub);
    wait_for_receiver_count(&runtime, baseline, "subscribe_timeline_messages").await;

    let sub = runtime.subscribe_chats("alice", false).await.unwrap();
    assert_eq!(runtime.events.receiver_count(), baseline + 1);
    drop(sub);
    wait_for_receiver_count(&runtime, baseline, "subscribe_chats").await;

    let sub = runtime.subscribe_chat_list("alice", false).await.unwrap();
    assert_eq!(runtime.events.receiver_count(), baseline + 1);
    drop(sub);
    wait_for_receiver_count(&runtime, baseline, "subscribe_chat_list").await;

    let sub = runtime
        .subscribe_group_state("alice", &group_id_hex)
        .await
        .unwrap();
    assert_eq!(runtime.events.receiver_count(), baseline + 1);
    drop(sub);
    wait_for_receiver_count(&runtime, baseline, "subscribe_group_state").await;

    let sub = runtime.subscribe_notifications().unwrap();
    assert_eq!(runtime.events.receiver_count(), baseline + 1);
    drop(sub);
    wait_for_receiver_count(&runtime, baseline, "subscribe_notifications").await;

    runtime.shutdown_and_close().await.unwrap();
}

/// `spawn_create_catch_up` must be tracked alongside invite catch-ups so
/// shutdown drains it and refuses new spawns once shutting down, and
/// `create_group_with_prepared_initial_image` must schedule post-create
/// catch-up just like `create_group` (mdk#3801).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_catch_up_is_tracked_and_wired_for_prepared_initial_image() {
    let dir = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app =
        MarmotApp::with_relay(dir.path(), "wss://relay.example").with_test_relay_client(relay);

    // Stage and mark a prepared initial group image uploaded before starting
    // the worker, so no background scoped publish can race the direct storage
    // update against the read-state oracle (#4118).
    let png = include_bytes!("../../tests/fixtures/images/1x1.png");
    let staged = {
        let client = app.client("alice").await.unwrap();
        client
            .stage_prepared_initial_group_image(png, "image/png")
            .unwrap()
    };
    app.account_storage("alice")
        .unwrap()
        .app_storage()
        .mark_prepared_group_image_upload_uploaded(&staged.upload_id, crate::unix_now_seconds())
        .unwrap();

    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    crate::worker_fences::worker_startup_finished(&runtime, "alice")
        .await
        .unwrap();

    let telemetry = runtime.shared_services().observer.performance().clone();
    let before = telemetry
        .snapshot()
        .group_create_post_mutation_catch_up
        .attempts;
    let manager = &runtime.accounts;
    let catch_ups = &manager.invite_catch_up_tasks;
    assert!(catch_ups.lock().unwrap().handles.is_empty());
    let barrier = Arc::new(tokio::sync::Notify::new());
    runtime
        .shared_services()
        .set_create_group_catch_up_barrier(Some(barrier.clone()));
    let created = runtime
        .create_group_with_prepared_initial_image(
            "alice",
            "prepared image group",
            &[],
            None,
            staged.upload_id,
        )
        .await
        .unwrap();
    assert!(created.operation.is_some());
    {
        let tasks = catch_ups.lock().unwrap();
        assert_eq!(tasks.handles.len(), 1);
        if cfg!(feature = "test-policy-overrides") {
            assert!(!tasks.handles[0].is_finished());
        }
    }
    barrier.notify_one();

    tokio::time::timeout(Duration::from_secs(5), async {
        while telemetry
            .snapshot()
            .group_create_post_mutation_catch_up
            .attempts
            <= before
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("create_group_with_prepared_initial_image must trigger post-create catch-up");

    // Once shutdown stops accepting catch-up tasks, `spawn_create_catch_up` must not spawn one.
    runtime.shutdown_and_close().await.unwrap();
    {
        let tasks = catch_ups.lock().unwrap();
        assert!(!tasks.accepting);
        assert!(tasks.handles.is_empty());
    }
    let (command, mut receiver) = crate::runtime::test_worker_channel(1);
    manager.spawn_create_catch_up(command);
    assert!(catch_ups.lock().unwrap().handles.is_empty());
    assert!(
        matches!(
            receiver.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ),
        "spawn_create_catch_up must not spawn after shutdown stops accepting tasks"
    );
}

/// `reset_incomplete_account_setup` must acquire the same canonical teardown
/// fences (generated setup + onboarding transaction + moderation reports +
/// generated removal) as `remove_account` before taking `worker_transactions`
/// (mdk#3801).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reset_incomplete_account_setup_acquires_teardown_fences() {
    let directory = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(directory.path());
    let keys = nostr::prelude::Keys::generate();
    let secret = keys.secret_key().to_secret_hex();
    let account = home.import_nostr_account(&secret).unwrap();
    let app = MarmotApp::with_relay(directory.path(), "wss://relay.example");

    crate::tests::account_database_from_an_older_build(&app, &account.label);
    app.ensure_strict_cutover_replacement_intent_before_session_open(&account.label)
        .unwrap();
    let runtime = MarmotAppRuntime::new(app.clone());

    let transaction = app.onboarding_transaction(&account.account_id_hex);
    let gate = transaction.lock().await;
    let reset = runtime.reset_incomplete_account_setup(&secret, true);
    tokio::pin!(reset);
    assert!(
        futures::poll!(reset.as_mut()).is_pending(),
        "reset_incomplete_account_setup must wait on the onboarding transaction fence"
    );
    assert!(
        runtime
            .setup
            .generated_setup_fenced_for_test(&account.account_id_hex),
        "reset_incomplete_account_setup must raise the generated-setup fence"
    );
    drop(gate);
    tokio::time::timeout(Duration::from_secs(5), reset)
        .await
        .expect("reset completes once onboarding transaction releases")
        .unwrap();
    assert!(matches!(
        home.account(&account.label),
        Err(AccountHomeError::UnknownAccount(_))
    ));
    runtime.shutdown_and_close().await.unwrap();
}

/// `reset_incomplete_account_setup` must not call `account_storage` before
/// acquiring the worker transaction, so a concurrent removal that has already
/// evicted caches cannot have its stale database handle repopulated before the
/// account directory is renamed (mdk#3801).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reset_incomplete_account_setup_does_not_repopulate_evicted_cache_during_removal() {
    let directory = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(directory.path());
    let keys = nostr::prelude::Keys::generate();
    let secret = keys.secret_key().to_secret_hex();
    let account = home.import_nostr_account(&secret).unwrap();
    let app = MarmotApp::with_relay(directory.path(), "wss://relay.example");

    crate::tests::account_database_from_an_older_build(&app, &account.label);
    app.ensure_strict_cutover_replacement_intent_before_session_open(&account.label)
        .unwrap();
    let runtime = MarmotAppRuntime::new(app.clone());

    // Simulate `remove_account` holding `worker_transactions` right after
    // `drop_account_caches` and before `account_home().remove_account`.
    let tx_guard = runtime.accounts.worker_transactions.lock().await;
    app.drop_account_caches(&account.label);
    assert!(!app.account_storage_cached_for_test(&account.label));

    let reset = tokio::spawn({
        let runtime = runtime.clone();
        let secret = secret.clone();
        async move { runtime.reset_incomplete_account_setup(&secret, true).await }
    });
    // Wait until `reset` has completed its preflight, acquired the lifecycle
    // fences, and is parked on `worker_transactions`.
    tokio::time::timeout(Duration::from_secs(5), async {
        while !runtime
            .setup
            .generated_setup_fenced_for_test(&account.account_id_hex)
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("reset reaches lifecycle fences and waits on worker_transactions");
    assert!(
        !app.account_storage_cached_for_test(&account.label),
        "reset preflight must not reopen account_storage before acquiring worker_transactions"
    );

    // Finish the simulated removal and release the transaction.
    home.remove_account(&account.label).unwrap();
    drop(tx_guard);
    let err = tokio::time::timeout(Duration::from_secs(5), reset)
        .await
        .expect("reset finishes after removal releases worker_transactions")
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(
            err,
            AppError::AccountHome(AccountHomeError::UnknownAccount(_))
        ),
        "expected UnknownAccount after concurrent removal, got {err:?}"
    );
    assert!(
        !app.account_storage_cached_for_test(&account.label),
        "account storage cache must remain empty after removal"
    );
    runtime.shutdown_and_close().await.unwrap();
}

/// An import must not open `account_storage` before acquiring
/// `worker_transactions`: its legacy-setup check opens the account database, so
/// a concurrent removal that has already evicted the caches would have its
/// deleted database handle cached again before the account directory is renamed
/// (mdk#3801).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_legacy_check_does_not_repopulate_evicted_cache_during_removal() {
    use nostr::prelude::ToBech32;

    let directory = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(directory.path());
    let keys = nostr::prelude::Keys::generate();
    let secret = keys.secret_key().to_secret_hex();
    let account = home.import_nostr_account(&secret).unwrap();
    let app = MarmotApp::with_relay(directory.path(), "wss://relay.example");

    crate::tests::account_database_from_an_older_build(&app, &account.label);
    app.ensure_strict_cutover_replacement_intent_before_session_open(&account.label)
        .unwrap();
    let runtime = MarmotAppRuntime::new(app.clone());
    let nsec = keys.secret_key().to_bech32().unwrap();

    // Simulate `remove_account` holding `worker_transactions` right after
    // `drop_account_caches` and before `account_home().remove_account`.
    let tx_guard = runtime.accounts.worker_transactions.lock().await;
    app.drop_account_caches(&account.label);
    let cached = || app.account_storage_cached_for_test(&account.label);
    assert!(!cached());

    // Poll the import itself once while removal holds `worker_transactions`.
    // Its first wait is that lock, so a single poll runs it as far as it can go:
    // `Pending` proves it parked there, and the cache must still be empty.
    let mut import = Box::pin(runtime.create_or_import_account(AccountSetupRequest {
        import_nsec: Some(Zeroizing::new(nsec)),
        ..AccountSetupRequest::default()
    }));
    assert!(
        futures::poll!(import.as_mut()).is_pending(),
        "the import must be parked on worker_transactions while removal holds it"
    );
    assert!(
        !cached(),
        "the import must not reopen account_storage before acquiring worker_transactions"
    );

    home.remove_account(&account.label).unwrap();
    drop(tx_guard);
    // Only the parked window above is asserted. The removal finished first, so
    // the import has no account to resume and would go on to a fresh import
    // against an unreachable relay; drop it instead of waiting for that.
    drop(import);
    runtime.shutdown_and_close().await.unwrap();
}

/// An import that waited for a removal must not carry on once shutdown began
/// meanwhile: it reports `RuntimeStopping` instead of running its legacy-setup
/// check, which can write recovery state, and reporting a recovery error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_waiting_for_removal_stops_when_shutdown_begins() {
    use nostr::prelude::ToBech32;

    let directory = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(directory.path());
    let keys = nostr::prelude::Keys::generate();
    let secret = keys.secret_key().to_secret_hex();
    let account = home.import_nostr_account(&secret).unwrap();
    let app = MarmotApp::with_relay(directory.path(), "wss://relay.example");

    crate::tests::account_database_from_an_older_build(&app, &account.label);
    app.ensure_strict_cutover_replacement_intent_before_session_open(&account.label)
        .unwrap();
    let runtime = MarmotAppRuntime::new(app.clone());
    let nsec = keys.secret_key().to_bech32().unwrap();

    let tx_guard = runtime.accounts.worker_transactions.lock().await;
    app.drop_account_caches(&account.label);
    // Park the import on the lock with one poll, start shutdown, release the
    // lock and finish that same future.
    let mut import = Box::pin(runtime.create_or_import_account(AccountSetupRequest {
        import_nsec: Some(Zeroizing::new(nsec)),
        ..AccountSetupRequest::default()
    }));
    assert!(
        futures::poll!(import.as_mut()).is_pending(),
        "the import must be parked on worker_transactions while it is held"
    );

    runtime.accounts.shared.lifecycle().begin_shutdown();
    drop(tx_guard);
    let result = tokio::time::timeout(Duration::from_secs(10), import)
        .await
        .expect("the import finishes once the lock is released");
    assert!(
        matches!(result, Err(AppError::RuntimeStopping)),
        "an import that waited through a shutdown must report RuntimeStopping, got {result:?}"
    );
    let _ = runtime.shutdown_and_close().await;
}

type VaultHook = Arc<std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>>;

/// Runs a hook the next time the account home asks the vault about an account
/// id. Deleting an account asks after the caches are evicted and before the
/// account directory is renamed.
struct HookedSecretStore {
    store: marmot_account::LocalFileSecretStore,
    hook: VaultHook,
}

impl marmot_account::AccountSecretStore for HookedSecretStore {
    fn has_secret_for_label(&self, label: &str) -> marmot_account::AccountHomeResult<bool> {
        self.store.has_secret_for_label(label)
    }
    fn has_secret_for_account_id(
        &self,
        account_id_hex: &str,
    ) -> marmot_account::AccountHomeResult<bool> {
        let hook = self.hook.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
        self.store.has_secret_for_account_id(account_id_hex)
    }
    fn write_secret(
        &self,
        account: &AccountSummary,
        keys: &nostr::prelude::Keys,
    ) -> marmot_account::AccountHomeResult<()> {
        self.store.write_secret(account, keys)
    }
    fn load_secret(
        &self,
        account: &AccountSummary,
    ) -> marmot_account::AccountHomeResult<nostr::prelude::Keys> {
        self.store.load_secret(account)
    }
    fn remove_secret(&self, account: &AccountSummary) -> marmot_account::AccountHomeResult<()> {
        self.store.remove_secret(account)
    }
}

/// A read that starts while an account is being deleted, after its caches were
/// evicted, must not reopen the database that is about to go. The handle would
/// stay cached under the label, and an account added there again would save to
/// a deleted file. Covers removal, the reset of an unfinished setup, and both
/// rollbacks of a failed one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_during_account_deletion_never_reopens_the_deleted_database() {
    #[derive(Clone, Copy, Debug)]
    enum Deletion {
        Remove,
        ResetIncompleteSetup,
        RollBackSetup,
        RollBackImport,
    }

    for deletion in [
        Deletion::Remove,
        Deletion::ResetIncompleteSetup,
        Deletion::RollBackSetup,
        Deletion::RollBackImport,
    ] {
        let root = tempfile::tempdir().unwrap();
        let hook = VaultHook::default();
        let home = AccountHome::open_with_secret_store(
            root.path(),
            Arc::new(HookedSecretStore {
                store: marmot_account::LocalFileSecretStore::new(root.path()),
                hook: hook.clone(),
            }),
        );
        let app =
            MarmotApp::with_relays_and_account_home(root.path(), vec![], home.clone()).unwrap();
        let runtime = app.runtime();
        let accounts = runtime.accounts();
        let secret = nostr::prelude::Keys::generate()
            .secret_key()
            .to_secret_hex();
        let account = match deletion {
            Deletion::RollBackImport => home
                .import_nostr_account_idempotent(&secret)
                .unwrap()
                .account()
                .clone(),
            _ => home.import_nostr_account(&secret).unwrap(),
        };
        if matches!(deletion, Deletion::ResetIncompleteSetup) {
            crate::tests::account_database_from_an_older_build(&app, &account.label);
            app.ensure_strict_cutover_replacement_intent_before_session_open(&account.label)
                .unwrap();
        }
        app.expired_ratchet_tree_invites(&account.label).unwrap();
        assert!(app.account_storage_cached_for_test(&account.label));

        let (started, read) = std::sync::mpsc::channel();
        *hook.lock().unwrap() = Some(Box::new({
            let (app, label) = (app.clone(), account.label.clone());
            move || {
                assert!(!app.account_storage_cached_for_test(&label), "evicted");
                let lock = crate::sqlcipher::database_open_lock(&app.account_storage_path(&label));
                let read = std::thread::spawn(move || app.expired_ratchet_tree_invites(&label));
                // Go on once the read is over, or waits on the lock the
                // deletion holds: then the lock has three owners.
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                while !read.is_finished() && Arc::strong_count(&lock) < 3 {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "the read neither finished nor reached the database lock"
                    );
                    std::thread::yield_now();
                }
                started.send(read).unwrap();
            }
        }));
        match deletion {
            Deletion::Remove => accounts.remove_account(&account.label).await.unwrap(),
            Deletion::ResetIncompleteSetup => runtime
                .reset_incomplete_account_setup(&secret, true)
                .await
                .unwrap(),
            Deletion::RollBackSetup => assert!(matches!(
                accounts.rollback_account_after_setup_failure::<()>(
                    &account.label,
                    AppError::MissingDefaultRelays
                ),
                Err(AppError::MissingDefaultRelays)
            )),
            Deletion::RollBackImport => assert!(matches!(
                accounts.rollback_import_after_setup_failure::<()>(
                    &account,
                    AppError::MissingDefaultRelays
                ),
                Err(AppError::MissingDefaultRelays)
            )),
        }
        let read = read
            .try_recv()
            .expect("the deletion asked the vault")
            .join()
            .unwrap();

        home.import_nostr_account(&secret).unwrap();
        runtime
            .set_local_notifications_enabled(&account.label, false)
            .unwrap();
        let saved = MarmotApp::with_relays(root.path(), vec![])
            .notification_settings(&account.label)
            .unwrap();
        assert!(
            !saved.local_notifications_enabled,
            "{deletion:?}: the account added again saved to the deleted database"
        );
        assert!(
            matches!(
                read,
                Err(AppError::AccountHome(AccountHomeError::UnknownAccount(_)))
            ),
            "{deletion:?}: {read:?}"
        );
        runtime.shutdown_and_close().await.unwrap();
    }
}

/// Continuous broadcast traffic must not starve block-list refreshes on
/// `subscribe_timeline_messages` or chat mute expiry on
/// `subscribe_chat_list` (mdk#3801).
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn broadcast_traffic_does_not_starve_block_list_refresh_or_mute_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(dir.path());
    let alice = home.create_account("alice").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    // Anchor virtual chat-list time to the current wall clock so SQLite reads
    // and the virtual clock agree while keeping a 60-second mute deadline
    // immune to runner load.
    let base_ms = crate::notifications::unix_now_ms();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(relay)
        .with_virtual_chat_list_clock(base_ms);
    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    let group_id = runtime
        .create_group("alice", "unbiased select", &[], None)
        .await
        .unwrap()
        .operation
        .expect("group created");
    let group_id_hex = hex::encode(group_id.as_slice());

    let mute_until = base_ms + 60_000;
    app.set_chat_muted("alice", &group_id_hex, Some(mute_until))
        .unwrap();

    let mut timeline = runtime
        .subscribe_timeline_messages("alice", TimelineMessageQuery::default())
        .await
        .unwrap();
    let mut chat_list = runtime.subscribe_chat_list("alice", false).await.unwrap();
    assert!(
        chat_list
            .snapshot
            .iter()
            .any(|row| row.group_id_hex == group_id_hex && row.muted),
        "chat list snapshot must start muted"
    );

    let base_row = chat_list
        .snapshot
        .iter()
        .find(|row| row.group_id_hex == group_id_hex)
        .unwrap()
        .clone();
    const BURST: usize = 64;

    // 1. Mark the mute expired in storage and deliver an initial projection
    // setting `mute_expiries` to `base_ms` (already due at virtual t=0),
    // followed synchronously by `BURST` ready broadcast events. Under a biased
    // select prioritizing `events.recv()`, all 64 projections drain ahead of
    // `MuteChanged`; under an unbiased work select, `MuteChanged` fires well
    // before all 64 drain (failure probability <= (1/2)^64).
    app.set_chat_muted("alice", &group_id_hex, Some(base_ms - 1))
        .unwrap();
    for i in 0..=BURST {
        let mut row = base_row.clone();
        row.pinned_position = Some(i as u32);
        row.muted = true;
        row.muted_until_ms = Some(base_ms);
        let _ = runtime.events.send(MarmotAppEvent::ProjectionUpdated(
            crate::RuntimeProjectionUpdate {
                account_id_hex: alice.account_id_hex.clone(),
                account_label: "alice".into(),
                update: crate::AppProjectionUpdate {
                    group_id_hex: group_id_hex.clone(),
                    chat_list_trigger: ChatListUpdateTrigger::NewLastMessage,
                    chat_list_row: Some(row),
                    timeline_messages: Vec::new(),
                    timeline_changes: Vec::new(),
                },
            },
        ));
    }

    let mut chat_list_saw_mute_expiry_before_burst_end = false;
    // Allow 1 extra slot for the initial projection that arms `mute_expiries = base_ms`.
    for _ in 0..=BURST {
        let update = tokio::time::timeout(Duration::from_secs(5), chat_list.recv())
            .await
            .expect("chat list subscription delivers update")
            .expect("chat list subscription stays open");
        if matches!(
            update,
            RuntimeChatListUpdate::Row {
                trigger: ChatListUpdateTrigger::MuteChanged,
                ..
            }
        ) {
            chat_list_saw_mute_expiry_before_burst_end = true;
            break;
        }
    }
    assert!(
        chat_list_saw_mute_expiry_before_burst_end,
        "biased broadcast select starved chat list MuteChanged behind all {BURST} ready broadcast events"
    );

    // 2. Trigger a block-list change SYNCHRONOUSLY alongside `BURST` matching
    // timeline projections so `block_changes.changed()` and all 64 broadcast
    // events are simultaneously ready on `subscribe_timeline_messages`.
    let blocked_pubkey = nostr::prelude::Keys::generate().public_key().to_hex();
    let storage = app.account_storage("alice").unwrap().app_storage();
    let store_epoch = storage.chat_presentation_version().unwrap().store_epoch;
    let adopted = storage
        .adopt_block_list(
            &storage_sqlite::StoredBlockList {
                event_id: "aa".repeat(32),
                event_created_at: crate::unix_now_seconds().max(1),
                public_tags: Vec::new(),
                private_tags: vec![vec!["p".into(), blocked_pubkey.clone()]],
            },
            &[(blocked_pubkey, true)],
            crate::notifications::unix_now_ms(),
            &alice.account_id_hex,
            &MarmotApp::chat_list_mention_classifier(&alice.account_id_hex),
        )
        .unwrap();
    assert!(adopted, "block list update must be adopted");
    app.inner.block_list_updates.send_modify(|revisions| {
        let revision = revisions.entry(store_epoch).or_default();
        *revision = revision.wrapping_add(1);
    });
    for i in 0..BURST {
        let _ = runtime.events.send(MarmotAppEvent::ProjectionUpdated(
            crate::RuntimeProjectionUpdate {
                account_id_hex: alice.account_id_hex.clone(),
                account_label: "alice".into(),
                update: crate::AppProjectionUpdate {
                    group_id_hex: group_id_hex.clone(),
                    chat_list_trigger: ChatListUpdateTrigger::NewLastMessage,
                    chat_list_row: None,
                    timeline_messages: Vec::new(),
                    timeline_changes: vec![storage_sqlite::TimelineMessageChange::Remove {
                        message_id_hex: format!("{i:064x}"),
                        reason: storage_sqlite::TimelineRemoveReason::Invalidated,
                    }],
                },
            },
        ));
    }

    let mut timeline_saw_policy_before_burst_end = false;
    for _ in 0..BURST {
        let signal = tokio::time::timeout(Duration::from_secs(5), timeline.updates.recv())
            .await
            .expect("timeline subscription delivers signal")
            .expect("timeline subscription stays open");
        if matches!(
            signal,
            crate::runtime::subscriptions::TimelineSubscriptionSignal::PolicyRefresh
        ) {
            timeline_saw_policy_before_burst_end = true;
            break;
        }
    }
    assert!(
        timeline_saw_policy_before_burst_end,
        "biased broadcast select starved timeline block-list PolicyRefresh behind all {BURST} ready broadcast events"
    );

    drop(timeline);
    drop(chat_list);
    runtime.shutdown_and_close().await.unwrap();
}

/// Teardown (`deactivate_account`) must wait for an in-flight worker reconnect
/// blocking open to drain (and drop any rejected `OpenedAccount`) before
/// evicting caches, so the abandoned reconnect open cannot repopulate
/// the account's storage after teardown returns (mdk#3801).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn teardown_waits_for_in_flight_reconnect_open_before_evicting_caches() {
    let dir = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(dir.path());
    let alice = home.create_account("alice").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app =
        MarmotApp::with_relay(dir.path(), "wss://relay.example").with_test_relay_client(relay);
    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();

    // Hold the reconnect's blocking `open_account` at `SessionOpen`.
    let (reached, proceed) = install_local_open_gate(&app, "alice");
    let mut events = runtime.subscribe();
    let manager = &runtime.accounts;
    let (commands, stopping) = {
        let workers = manager.workers.lock().await;
        let worker = &workers[&alice.account_id_hex];
        (worker.commands.clone(), worker.tasks.token())
    };

    runtime
        .shared_services()
        .relay_plane()
        .simulate_notification_consumer_exit_for_test();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match events.recv().await {
                Ok(MarmotAppEvent::AccountError(error))
                    if error.message.starts_with("runtime receive failed") =>
                {
                    break;
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    panic!("runtime events closed before receive failure");
                }
            }
        }
    })
    .await
    .expect("consumer exit triggers reconnect loop");

    // Interrupt the reconnect backoff sleep immediately so the worker enters
    // its blocking reconnect open without waiting for wall-clock backoff.
    let (respond, _rx) = oneshot::channel();
    let _ = commands.try_send(LifecycleCommand::ConnectivityRestored { respond }.into());
    wait_for_test_signal(reached, "reconnect SessionOpen gate").await;

    let lifecycle = manager.shared.lifecycle();
    let opens = || lifecycle.active_account_opens_for_account(&alice.account_id_hex);
    assert_eq!(opens(), 1);
    // The worker joins its reconnect before it exits. Hold a settings read
    // outside that worker so the lifecycle drain still has work after reaping.
    let (_, settings_open) = runtime.open_chat_notification_account("alice").unwrap();
    let mut deactivate = std::pin::pin!(manager.deactivate_account("alice"));
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        tokio::select! {
            () = stopping.cancelled() => {},
            result = &mut deactivate => panic!("teardown returned with the reconnect held: {result:?}"),
        }
    }).await.expect("sign-out reaches the worker task drain");
    assert!(futures::poll!(&mut deactivate).is_pending());
    assert!(
        !manager
            .workers
            .lock()
            .await
            .contains_key(&alice.account_id_hex)
    );
    assert!(home.account("alice").unwrap().signed_out);
    assert_eq!(opens(), 2);
    assert_eq!(manager.worker_reapers.lock().unwrap().len(), 1);
    assert!(app.account_storage_cached_for_test("alice"));
    proceed.send(()).unwrap();
    timeout(
        Duration::from_secs(5),
        std::future::poll_fn(|cx| {
            assert!(
                deactivate.as_mut().poll(cx).is_pending(),
                "teardown skipped the account-open drain"
            );
            if manager.worker_reapers.lock().unwrap().is_empty() {
                std::task::Poll::Ready(())
            } else {
                std::task::Poll::Pending
            }
        }),
    )
    .await
    .expect("the worker exits and its reaper finishes");
    assert!(commands.is_closed());
    assert_eq!(opens(), 1);
    assert!(app.account_storage_cached_for_test("alice"));
    drop(settings_open);
    tokio::time::timeout(Duration::from_secs(5), deactivate)
        .await
        .expect("deactivate finishes once the last open drains")
        .unwrap();
    assert_eq!(opens(), 0);
    assert!(
        !app.account_storage_cached_for_test("alice"),
        "abandoned reconnect open must not repopulate evicted account storage cache"
    );
    runtime.shutdown_and_close().await.unwrap();
}

/// Subscription opens must participate in the account-open teardown fence so
/// an account marked tearing down is rejected without repopulating evicted
/// storage (mdk#3805).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscriptions_refuse_tearing_down_account_without_caching_storage() {
    let dir = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(dir.path());
    let alice = home.create_account("alice").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app =
        MarmotApp::with_relay(dir.path(), "wss://relay.example").with_test_relay_client(relay);
    let runtime = MarmotAppRuntime::new(app.clone());

    app.drop_account_caches("alice");
    assert!(!app.account_storage_cached_for_test("alice"));

    runtime
        .accounts
        .set_account_tearing_down(&alice.account_id_hex, true);

    fn assert_refused<T>(app: &MarmotApp, method: &str, result: Result<T, AppError>) {
        let Err(err) = result else {
            panic!("{method} must refuse an account tearing down");
        };
        assert!(
            matches!(
                err,
                AppError::AccountHome(AccountHomeError::UnknownAccount(_))
            ),
            "expected UnknownAccount from {method}, got {err:?}"
        );
        assert!(
            !app.account_storage_cached_for_test("alice"),
            "rejected {method} must not reopen the account's storage"
        );
    }
    assert_refused(
        &app,
        "subscribe_messages",
        runtime
            .subscribe_messages("alice", AppMessageQuery::default())
            .await,
    );
    assert_refused(
        &app,
        "subscribe_timeline_messages",
        runtime
            .subscribe_timeline_messages("alice", TimelineMessageQuery::default())
            .await,
    );

    runtime
        .accounts
        .set_account_tearing_down(&alice.account_id_hex, false);
    runtime.shutdown_and_close().await.unwrap();
}

pub(crate) async fn trigger_worker_reconnect(runtime: &MarmotAppRuntime, account_id_hex: &str) {
    let reopens_before = startup_stage_snapshot(runtime, RuntimeOp::WorkerReopen).completed;
    let mut events = runtime.subscribe();
    let commands = runtime
        .accounts
        .workers
        .lock()
        .await
        .get(account_id_hex)
        .expect("worker running")
        .commands
        .clone();
    runtime
        .shared_services()
        .relay_plane()
        .simulate_notification_consumer_exit_for_test();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match events.recv().await {
                Ok(MarmotAppEvent::AccountError(error))
                    if error.account_id_hex == account_id_hex
                        && error.message.starts_with("runtime receive failed") =>
                {
                    break;
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    panic!("runtime events closed before receive failure");
                }
            }
        }
    })
    .await
    .expect("consumer exit triggers reconnect loop");

    let (respond, _rx) = oneshot::channel();
    let _ = commands.try_send(LifecycleCommand::ConnectivityRestored { respond }.into());

    tokio::time::timeout(Duration::from_secs(10), async {
        while startup_stage_snapshot(runtime, RuntimeOp::WorkerReopen).completed == reopens_before {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("worker reopen finished");

    // Send a worker-channel command directly (bypassing published read-state
    // snapshots) so we only return after the replacement client has completed
    // hydration, transport preparation, and open-time network maintenance.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let (respond, rx) = crate::runtime::ReadReply::unobserved();
            if commands
                .send(MaintenanceCommand::PeriodicMaintenancePolicy { respond }.into())
                .await
                .is_err()
            {
                panic!("worker command channel closed during reconnect");
            }
            if matches!(rx.await, Ok(Ok(_))) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("reopened worker serving commands");
}

/// `pause_maintenance` survives account worker reconnects, initializes recovery
/// status for already-owing quiet chats on the reopened paused runner without
/// sending history requests, and `resume_maintenance` restores unpaused
/// maintenance across subsequent reconnects (`mdk#2923`, `mdk#4625`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pause_maintenance_survives_worker_reconnect_and_resumes_cleanly() {
    use futures::future::BoxFuture;
    use nostr_sdk::local_relay::{QueryPolicy, QueryPolicyResult};
    use nostr_sdk::prelude::Filter;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone, Debug, Default)]
    struct CountHistoryRequests {
        count: Arc<AtomicUsize>,
    }

    impl QueryPolicy for CountHistoryRequests {
        fn admit_query<'a>(
            &'a self,
            query: &'a mut Filter,
            _addr: &'a std::net::SocketAddr,
        ) -> BoxFuture<'a, QueryPolicyResult> {
            Box::pin(async move {
                if query.until.is_some() && query.ids.is_none() {
                    self.count.fetch_add(1, Ordering::SeqCst);
                }
                QueryPolicyResult::Accept
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(dir.path());
    let alice = home.create_account("alice").unwrap();
    let history_requests = CountHistoryRequests::default();
    let relay = crate::tests::limited_relay::app_relay_builder()
        .query_policy(history_requests.clone())
        .build();
    relay.run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        &relay_url,
        crate::MarmotAppConfig::white_noise()
            .with_device_groups(false)
            .with_allow_loopback_relay_endpoints(true),
    );
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("pause reconnect", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    client.sync().await.unwrap();
    let group_hex = hex::encode(group.as_slice());
    let nostr_group_id: [u8; 32] = hex::decode(
        &app.load_state("alice")
            .unwrap()
            .groups
            .iter()
            .find(|record| record.group_id_hex == group_hex)
            .expect("created group persisted")
            .nostr_routing
            .nostr_group_id_hex,
    )
    .unwrap()
    .try_into()
    .unwrap();
    let route = storage_sqlite::TransportReconciliationRoute::Group(nostr_group_id);
    drop(client);

    // Save a recent cursor, so every live REQ from here on asks only for the
    // last few minutes. Without one it asks for everything, and a relay that
    // answers the reopened REQ before the first paused survey pays the debt
    // uncovered below, which then owes nothing to report.
    let started = crate::unix_now_seconds();
    let mut state = app.load_state("alice").unwrap();
    state.last_transport_timestamp = Some(started.saturating_sub(60));
    app.save_state(&state).unwrap();
    // Leave a hole older than that for startup recovery to fetch, so the wait
    // below cannot end before the recovery has run.
    let ledger = app.account_storage("alice").unwrap().app_storage();
    ledger
        .uncover_recovery_coverage(
            std::slice::from_ref(&route),
            started.saturating_sub(600),
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();

    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    // Let the initial startup recovery pass drain before pausing so no
    // pre-pause sweep races with the paused reconnect request count.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let recovered = ledger
                .recovery_unit_debt(&route, &relay_url, started.saturating_sub(10))
                .unwrap()
                .is_empty();
            let status = runtime.account_recovery_status("alice").await.unwrap();
            if recovered && status.catching_up_group_ids_hex.is_empty() && !status.inbox_catching_up
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("initial recovery settles before pause");

    // Count requests only once the paused runner is idle with no lane left,
    // so none it had already begun lands in the paused reconnect's count.
    let mut paused_idle = app.inner.recovery_runner_paused_idle.subscribe();
    let _ = paused_idle.borrow_and_update();
    runtime.pause_maintenance("alice").await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), paused_idle.changed())
        .await
        .expect("paused runner must go idle before reconnect")
        .expect("paused_idle watch stays open");
    assert!(
        runtime
            .maintenance_status("alice", &group)
            .await
            .unwrap()
            .paused,
        "maintenance is paused before reconnect"
    );

    // Give the quiet group history debt while paused before reconnecting so the
    // reopened worker spawns a fresh paused runner with no prior status
    // watermark.
    let closing_runner = paused_idle.borrow_and_update().runner;
    let history_before_paused_reconnect = history_requests.count.load(Ordering::SeqCst);
    let now = crate::unix_now_seconds();
    ledger
        .uncover_recovery_coverage(
            std::slice::from_ref(&route),
            now.saturating_sub(3600),
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();

    trigger_worker_reconnect(&runtime, &alice.account_id_hex).await;
    assert!(
        runtime
            .maintenance_status("alice", &group)
            .await
            .unwrap()
            .paused,
        "pause_maintenance must survive worker reconnect"
    );

    // The reopened paused runner must initialize recovery status for the owing
    // quiet chat on its first survey without sending any history requests.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let status = runtime.account_recovery_status("alice").await.unwrap();
            if status.catching_up_group_ids_hex.contains(&group_hex) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("owing quiet chat must appear in account_recovery_status after paused reconnect");
    // The status is published before the runner picks what to fetch, so count
    // only once the reopened runner, not the closing one, has gone idle with
    // the debt its survey found still owed.
    tokio::time::timeout(
        Duration::from_secs(5),
        paused_idle
            .wait_for(|idle| idle.runner != closing_runner && idle.catching_up.contains(&route)),
    )
    .await
    .expect("reopened paused runner must go idle still owing the quiet chat")
    .expect("paused_idle watch stays open");
    assert_eq!(
        history_requests.count.load(Ordering::SeqCst),
        history_before_paused_reconnect,
        "paused runner initialized after worker reconnect must not send history requests"
    );

    // Queueing a manual self-update while paused must remain held in Paused
    // state rather than executing on the reopened client.
    runtime
        .schedule_manual_self_update("alice", &group)
        .await
        .unwrap();
    let after_schedule = runtime.maintenance_status("alice", &group).await.unwrap();
    assert!(after_schedule.paused);
    assert!(
        !after_schedule.obligations.is_empty(),
        "manual self-update obligation stays queued while paused after reconnect"
    );

    runtime.resume_maintenance("alice").await.unwrap();
    assert!(
        !runtime
            .maintenance_status("alice", &group)
            .await
            .unwrap()
            .paused,
        "maintenance resumes cleanly"
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let status = runtime.account_recovery_status("alice").await.unwrap();
            if !status.catching_up_group_ids_hex.contains(&group_hex) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("resuming maintenance must drain the owing quiet chat");
    assert!(
        history_requests.count.load(Ordering::SeqCst) > history_before_paused_reconnect,
        "resuming maintenance must actually fetch history from the relay instead of parking the unit"
    );
    // A live REQ keeps the second it opened in, and the reopened one can have
    // opened within `now`, so history owes only the seconds before that.
    let remaining_debt = ledger
        .recovery_unit_debt(&route, &relay_url, now.saturating_sub(1))
        .unwrap();
    assert!(
        remaining_debt.is_empty(),
        "resuming maintenance must restore coverage over the deliberately uncovered interval, remaining={remaining_debt:?}"
    );

    // A later reconnect after resume keeps maintenance unpaused.
    trigger_worker_reconnect(&runtime, &alice.account_id_hex).await;
    assert!(
        !runtime
            .maintenance_status("alice", &group)
            .await
            .unwrap()
            .paused,
        "resumed state must stay unpaused across a later reconnect"
    );
    runtime.shutdown_and_close().await.unwrap();
}

/// When a spawned recovery runner is idle under `pause_maintenance` with a
/// standing live tail on a fully covered quiet chat, disconnecting the relay
/// (without delivering a frame or writing to the ledger) must wake the paused
/// runner via `live_tail_ended_generation` to surface the chat in
/// `account_recovery_status()` with zero history requests (`mdk#4625`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paused_idle_runner_wakes_on_relay_disconnect_to_update_recovery_status_without_history_request()
 {
    use futures::future::BoxFuture;
    use nostr_sdk::local_relay::{QueryPolicy, QueryPolicyResult};
    use nostr_sdk::prelude::{Filter, Kind};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Clone, Debug, Default)]
    struct ObserveRelayQueries {
        history_requests: Arc<AtomicUsize>,
        live_group_sub_seen: Arc<AtomicBool>,
    }

    impl QueryPolicy for ObserveRelayQueries {
        fn admit_query<'a>(
            &'a self,
            query: &'a mut Filter,
            _addr: &'a std::net::SocketAddr,
        ) -> BoxFuture<'a, QueryPolicyResult> {
            Box::pin(async move {
                if query.until.is_some() && query.ids.is_none() {
                    self.history_requests.fetch_add(1, Ordering::SeqCst);
                } else if query.until.is_none()
                    && query.ids.is_none()
                    && query
                        .kinds
                        .as_ref()
                        .is_some_and(|kinds| kinds.contains(&Kind::MlsGroupMessage))
                {
                    self.live_group_sub_seen.store(true, Ordering::SeqCst);
                }
                QueryPolicyResult::Accept
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(dir.path());
    let _alice = home.create_account("alice").unwrap();
    let observer = ObserveRelayQueries::default();
    let relay = crate::tests::limited_relay::app_relay_builder()
        .query_policy(observer.clone())
        .build();
    relay.run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        &relay_url,
        crate::MarmotAppConfig::white_noise()
            .with_device_groups(false)
            .with_allow_loopback_relay_endpoints(true),
    );
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("paused disconnect status", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let group_hex = hex::encode(group.as_slice());
    let nostr_group_id: [u8; 32] = hex::decode(
        &app.load_state("alice")
            .unwrap()
            .groups
            .iter()
            .find(|record| record.group_id_hex == group_hex)
            .expect("created group persisted")
            .nostr_routing
            .nostr_group_id_hex,
    )
    .unwrap()
    .try_into()
    .unwrap();
    let route = storage_sqlite::TransportReconciliationRoute::Group(nostr_group_id);
    drop(client);

    // Seed an older coverage goal/hole before starting the runtime so the
    // unpaused runner sweeps through `history_end = live_from - 1`, leaving
    // `live_from` itself covered only by the standing live tail.
    let now = crate::unix_now_seconds();
    app.account_storage("alice")
        .unwrap()
        .app_storage()
        .uncover_recovery_coverage(
            std::slice::from_ref(&route),
            now.saturating_sub(600),
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();

    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();

    // Wait until the live group REQ has been served, the unpaused runner has
    // swept the older debt and gone idle (`catching_up` empty), and the live
    // tail is standing (`recovery_unit_debt` through `now - 10` is empty while
    // `live_from` itself stays uncovered in SQLite).
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let live_seen = observer.live_group_sub_seen.load(Ordering::SeqCst);
            let status = runtime.account_recovery_status("alice").await.unwrap();
            let older_settled = app
                .account_storage("alice")
                .unwrap()
                .app_storage()
                .recovery_unit_debt(&route, &relay_url, now.saturating_sub(10))
                .unwrap()
                .is_empty();
            if live_seen && older_settled && status.catching_up_group_ids_hex.is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("spawned runner must settle initial debt behind standing live tail and go idle");

    // Pause maintenance and synchronize on the runner entering its paused idle
    // `tokio::select!` wait (after BOTH admission and its pause-triggered
    // survey turn complete) BEFORE shutting down the relay.
    let mut paused_idle = app.inner.recovery_runner_paused_idle.subscribe();
    let _ = paused_idle.borrow_and_update();
    runtime.pause_maintenance("alice").await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), paused_idle.changed())
        .await
        .expect("paused runner must enter its paused idle wait before disconnect")
        .expect("paused_idle watch stays open");
    assert!(
        runtime
            .maintenance_status("alice", &group)
            .await
            .unwrap()
            .paused
    );
    let _ = paused_idle.borrow_and_update();
    let ledger = app.account_storage("alice").unwrap().app_storage();
    let status_mark_before = ledger.recovery_status_mark();
    let history_before_disconnect = observer.history_requests.load(Ordering::SeqCst);

    // Disconnect the relay without delivering any frame or writing to the
    // ledger. The standing live tail ending must wake the idle paused runner
    // and surface `group` in `account_recovery_status()` with zero history
    // requests.
    relay.shutdown();

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let status = runtime.account_recovery_status("alice").await.unwrap();
            if status.catching_up_group_ids_hex.contains(&group_hex) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("disconnecting the relay must wake the paused idle runner to update recovery status");
    // The status is published before the runner picks what to fetch, so count
    // only once it has gone idle again with the ended tail still owed.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            paused_idle
                .changed()
                .await
                .expect("paused_idle watch stays open");
            if paused_idle.borrow_and_update().catching_up.contains(&route) {
                break;
            }
        }
    })
    .await
    .expect("disconnect wake must return to paused idle still owing the quiet chat");
    assert_eq!(
        observer.history_requests.load(Ordering::SeqCst),
        history_before_disconnect,
        "waking the paused runner on relay disconnect must not issue any history request"
    );
    assert_eq!(
        ledger
            .recovery_status_changed_routes_since(status_mark_before)
            .1,
        Some(Vec::new()),
        "disconnect status update must happen without any SQLite recovery status write"
    );

    runtime.shutdown_and_close().await.unwrap();
}

/// On a paused worker reconnect, `finish_client_open_network_maintenance`
/// defers fresh automatic KeyPackage preparation (such as a generator upgrade)
/// until `resume_maintenance`, while leaving already-prepared publication
/// retries enabled (`mdk#2923`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paused_reconnect_defers_fresh_key_package_preparation_but_retries_prepared_publications() {
    use cgka_traits::maintenance::KEY_PACKAGE_GENERATION_REVISION;
    use cgka_traits::storage::MaintenanceStorage as _;

    // Part A: fresh generator upgrade waits while paused and runs on resume.
    let alice_dir = tempfile::tempdir().unwrap();
    let alice = marmot_account::AccountHome::open(alice_dir.path())
        .create_account("alice")
        .unwrap();
    let alice_relay = Arc::new(ScriptedPushRelayClient::default());
    let alice_app = MarmotApp::with_relay_and_config(
        alice_dir.path(),
        "wss://relay.example",
        crate::MarmotAppConfig::white_noise().with_device_groups(false),
    )
    .with_test_relay_client(alice_relay);
    let mut alice_client = alice_app.client("alice").await.unwrap();
    alice_client
        .runtime
        .publish_fresh_key_package()
        .await
        .unwrap();
    drop(alice_client);

    // Downgrade `generation_revision` before starting the account worker so no
    // background read-state publish can race this raw storage write against
    // the read-state oracle (`mdk#5372`).
    let alice_storage = alice_app.account_storage("alice").unwrap();
    let mut lifecycle = alice_storage
        .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
        .unwrap()
        .expect("alice lifecycle");
    let before_ref = lifecycle.current_key_package_ref.clone();
    lifecycle.generation_revision = 0;
    alice_storage
        .put_key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID, &lifecycle)
        .unwrap();

    // Hold startup sync until `PauseMaintenance` is deferred into the worker's
    // startup command FIFO, so the biased worker loop pauses maintenance before
    // initial startup catch-up calls `finish_client_open_network_maintenance`.
    let alice_runtime = MarmotAppRuntime::new(alice_app.clone());
    let startup_barrier = Arc::new(tokio::sync::Barrier::new(2));
    alice_runtime
        .shared_services()
        .set_next_startup_sync_barrier(startup_barrier.clone());
    alice_runtime.reconcile_accounts().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), startup_barrier.wait())
        .await
        .expect("worker reaches startup sync");
    let commands = alice_runtime
        .accounts()
        .worker_commands("alice")
        .await
        .unwrap();
    let (pause_tx, pause_rx) = oneshot::channel();
    commands
        .send(MaintenanceCommand::PauseMaintenance { respond: pause_tx }.into())
        .await
        .unwrap();
    crate::worker_fences::startup_sync_took_queued_commands(&alice_runtime, "alice")
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), startup_barrier.wait())
        .await
        .expect("worker releases startup sync");
    tokio::time::timeout(Duration::from_secs(5), pause_rx)
        .await
        .expect("pause_maintenance answered after releasing startup sync")
        .expect("pause_maintenance channel stays open")
        .unwrap();
    crate::worker_fences::worker_startup_finished(&alice_runtime, "alice")
        .await
        .unwrap();
    let after_paused_startup = alice_storage
        .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
        .unwrap()
        .expect("alice lifecycle after paused startup");
    assert_eq!(
        after_paused_startup.generation_revision, 0,
        "paused startup must not run a fresh generator upgrade before reconnect"
    );

    trigger_worker_reconnect(&alice_runtime, &alice.account_id_hex).await;
    let during_pause = alice_storage
        .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
        .unwrap()
        .expect("alice lifecycle after paused reconnect");
    assert_eq!(
        during_pause.generation_revision, 0,
        "paused reconnect must not run a fresh generator upgrade"
    );
    assert!(
        during_pause.pending_replacement.is_none(),
        "paused reconnect must not prepare new private KeyPackage material"
    );
    assert_eq!(during_pause.current_key_package_ref, before_ref);

    alice_runtime.resume_maintenance("alice").await.unwrap();
    // Verify the published runtime snapshot (not just raw storage) reflects the
    // upgraded KeyPackage, proving deferred resume work opened a read-state unit.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let published = alice_runtime
                .key_package_maintenance_status("alice")
                .await
                .unwrap();
            if let Some(current) = published
                && current.generation_revision == KEY_PACKAGE_GENERATION_REVISION
                && current.current_key_package_ref != before_ref
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("deferred generator upgrade runs and publishes read state after resume_maintenance");
    alice_runtime.shutdown_and_close().await.unwrap();

    // Part B: an already-prepared pending_replacement still retries directly in
    // `finish_client_open_network_maintenance` while paused (without ordinary
    // worker maintenance running).
    let bob_dir = tempfile::tempdir().unwrap();
    marmot_account::AccountHome::open(bob_dir.path())
        .create_account("bob")
        .unwrap();
    let bob_relay = Arc::new(ScriptedPushRelayClient::default());
    let bob_app = MarmotApp::with_relay_and_config(
        bob_dir.path(),
        "wss://relay.example",
        crate::MarmotAppConfig::white_noise().with_device_groups(false),
    )
    .with_test_relay_client(bob_relay.clone());
    let mut bob_client = bob_app.client("bob").await.unwrap();
    bob_client
        .runtime
        .publish_fresh_key_package()
        .await
        .unwrap();
    bob_relay.fail_publishes_of_kind(crate::KIND_MARMOT_KEY_PACKAGE);
    assert!(
        bob_client
            .runtime
            .publish_fresh_key_package()
            .await
            .is_err(),
        "relay failure stages a non-obsolete pending_replacement"
    );
    drop(bob_client);

    let bob_storage = bob_app.account_storage("bob").unwrap();
    let mut bob_lifecycle = bob_storage
        .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
        .unwrap()
        .expect("bob lifecycle");
    let prepared_ref = bob_lifecycle
        .pending_replacement
        .as_ref()
        .expect("pending_replacement staged before paused open")
        .key_package_ref
        .clone();
    // Clear the prior current KeyPackage so strict-cutover open maintenance
    // sees a non-current lifecycle and must enter the paused cutover retry
    // instead of clearing the cutover marker up front.
    bob_lifecycle.current_key_package = None;
    bob_lifecycle.current_key_package_ref = None;
    if let Some(pending) = bob_lifecycle.pending_replacement.as_mut() {
        for target in &mut pending.targets {
            target.last_attempt_at = None;
        }
    }
    bob_storage
        .put_key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID, &bob_lifecycle)
        .unwrap();

    bob_relay.allow_all_publish_kinds();
    assert!(bob_app.mark_key_package_cutover_replacement_pending("bob"));

    // Drive `finish_client_open_network_maintenance` directly on a paused
    // client before any account worker is started so ordinary periodic
    // maintenance cannot mask a missing paused cutover retry.
    let bob_runtime = MarmotAppRuntime::new(bob_app.clone());
    let mut paused_bob = open_runtime_local_test_client(&bob_app, &bob_runtime, "bob").await;
    paused_bob.prepare_transport().await.unwrap();
    paused_bob.pause_maintenance();
    bob_app
        .finish_client_open_network_maintenance(&mut paused_bob)
        .await;

    let current = bob_storage
        .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
        .unwrap()
        .expect("bob lifecycle after paused open maintenance");
    assert!(
        current.pending_replacement.is_none(),
        "finish_client_open_network_maintenance must retry already-prepared replacement while paused"
    );
    assert_eq!(
        current.current_key_package_ref.as_deref(),
        Some(prepared_ref.as_slice()),
        "paused retry must publish the exact already-prepared KeyPackage"
    );
    assert!(
        !bob_app.key_package_cutover_replacement_pending("bob"),
        "retrying the already-prepared replacement clears the pending cutover marker"
    );
    assert!(
        paused_bob.runtime.maintenance_is_paused(),
        "bob remains paused after retrying its already-prepared KeyPackage"
    );
    assert!(
        !paused_bob.open_network_maintenance_deferred,
        "completing the prepared cutover retry leaves no deferred open-time work"
    );
    drop(paused_bob);
    bob_runtime.shutdown_and_close().await.unwrap();
}

/// Pausing maintenance defers open-time automatic secondary KeyPackage
/// preparation (`publish_missing_secondary_key_packages_for_open`), but an
/// explicit caller such as `DeviceLinkOp::Start`
/// (`publish_missing_secondary_key_packages`) still publishes missing
/// secondary KeyPackages while paused (`mdk#2923`, `mdk#4237`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paused_maintenance_defers_open_secondary_prep_but_allows_explicit_device_link_publish() {
    use cgka_traits::storage::MaintenanceStorage as _;

    const PQ_SUITE: u16 = 0x0020;
    let dir = tempfile::tempdir().unwrap();
    marmot_account::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let pq_app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        crate::MarmotAppConfig::white_noise()
            .with_device_groups(false)
            .with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE]),
    )
    .with_test_relay_client(relay);
    let pq_runtime = MarmotAppRuntime::new(pq_app.clone());
    let mut client = open_runtime_local_test_client(&pq_app, &pq_runtime, "alice").await;
    client.prepare_transport().await.unwrap();
    // Publish the primary KeyPackage (which advertises both 0x0001 and 0x0020)
    // without publishing the secondary 0x0020 KeyPackage yet.
    client.runtime.publish_fresh_key_package().await.unwrap();
    let storage = pq_app.account_storage("alice").unwrap();
    assert!(
        storage.key_package_lifecycle(PQ_SUITE).unwrap().is_none(),
        "secondary suite has no KeyPackage before open-time or explicit publish"
    );

    client.pause_maintenance();
    assert!(
        client
            .publish_missing_secondary_key_packages_for_open()
            .await,
        "open-time pass must defer unprepared secondary KeyPackage while paused"
    );
    assert!(
        storage.key_package_lifecycle(PQ_SUITE).unwrap().is_none(),
        "open-time pass must not prepare secondary private material while paused"
    );

    // Explicit device-link path (`DeviceLinkOp::Start`) calls
    // `publish_missing_secondary_key_packages` and must not be blocked by pause.
    client.publish_missing_secondary_key_packages().await;
    let published = storage
        .key_package_lifecycle(PQ_SUITE)
        .unwrap()
        .expect("explicit publish created secondary KeyPackage lifecycle while paused");
    assert!(
        published.authored_event_id.is_some() && published.pending_replacement.is_none(),
        "explicit publish must complete secondary KeyPackage publication even while paused"
    );
    drop(client);
    pq_runtime.shutdown_and_close().await.unwrap();
}

/// When a Welcome consumes the current `0x0020` KeyPackage during startup
/// catch-up while the primary stays published and no urgent replacement is due,
/// open-time maintenance must wait for `marmot-session`'s 5–25 second
/// consumption-replacement jitter deadline rather than publishing immediately.
/// Urgent replacements (expiry) and explicit publication still run immediately
/// (`mdk#4462`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_welcome_consuming_secondary_key_package_waits_for_jitter_deadline() {
    use cgka_traits::storage::MaintenanceStorage as _;
    use std::sync::atomic::{AtomicU64, Ordering};

    const PQ_SUITE: u16 = 0x0020;

    struct ManualClock(Arc<AtomicU64>);
    impl marmot_session::WallClock for ManualClock {
        fn now(&self) -> cgka_traits::Timestamp {
            cgka_traits::Timestamp(self.0.load(Ordering::SeqCst))
        }
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst) * 1_000
        }
    }

    struct FixedSampleEntropy(u64);
    impl cgka_traits::EntropySource for FixedSampleEntropy {
        fn fill_bytes(&self, dest: &mut [u8]) {
            dest.fill(0x42);
        }
        fn sample_inclusive(&self, min: u64, max: u64) -> u64 {
            self.0.clamp(min, max)
        }
    }

    let relay = Arc::new(ScriptedPushRelayClient::default());
    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    marmot_account::AccountHome::open(alice_dir.path())
        .create_account("alice")
        .unwrap();
    let bob_id = marmot_account::AccountHome::open(bob_dir.path())
        .create_account("bob")
        .unwrap()
        .account_id_hex;

    let pq_config = || {
        crate::MarmotAppConfig::white_noise()
            .with_device_groups(false)
            .with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE])
    };
    let alice_app =
        MarmotApp::with_relay_and_config(alice_dir.path(), "wss://relay.example", pq_config())
            .with_test_relay_client(relay.clone());
    let bob_app =
        MarmotApp::with_relay_and_config(bob_dir.path(), "wss://relay.example", pq_config())
            .with_test_relay_client(relay.clone());

    let mut alice = crate::client::boxed(|| alice_app.client("alice"))
        .await
        .unwrap();
    alice.publish_key_package().await.unwrap();
    let mut bob_init = crate::client::boxed(|| bob_app.client("bob"))
        .await
        .unwrap();
    bob_init.publish_key_package().await.unwrap();
    drop(bob_init);

    let bob_storage = bob_app.account_storage("bob").unwrap();
    let bob_kp_publishes = || {
        relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.kind == crate::KIND_MARMOT_KEY_PACKAGE && event.pubkey == bob_id)
            .count()
    };

    async fn invite_bob_from_alice(
        alice_app: &MarmotApp,
        alice: &mut crate::AppClient,
        bob_id: &str,
        name: &str,
    ) {
        crate::tests::remember_test_member_inbox(alice_app, bob_id, "wss://relay.example");
        alice
            .create_group(name, &[bob_id])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture member");
    }

    // 1. Alice sends a PQ Welcome consuming Bob's current 0x0020 KeyPackage.
    invite_bob_from_alice(&alice_app, &mut alice, &bob_id, "startup welcome 1").await;

    // Reopen Bob locally (matching account_worker startup catch-up followed by
    // `finish_client_open_network_maintenance`) with a controlled clock and
    // fixed 12-second consumption-replacement draw.
    let now_secs = crate::unix_now_seconds();
    let clock_secs = Arc::new(AtomicU64::new(now_secs));
    let bob_runtime = MarmotAppRuntime::new(bob_app.clone());
    let mut bob = open_runtime_local_test_client(&bob_app, &bob_runtime, "bob").await;
    *bob.runtime = bob.runtime.with_maintenance_sources(
        Arc::new(ManualClock(Arc::clone(&clock_secs))),
        Arc::new(marmot_session::SystemMonotonicClock::default()),
        Arc::new(FixedSampleEntropy(12)),
    );
    bob.prepare_transport().await.unwrap();
    let mut cursor = 0usize;
    let events = relay.published_events.lock().unwrap()[cursor..].to_vec();
    cursor += events.len();
    for event in events
        .into_iter()
        .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
    {
        bob_app
            .inner
            .relay_plane
            .handle_relay_event_for_test(transport_nostr_adapter::NostrRelayEvent {
                endpoint: cgka_traits::TransportEndpoint("wss://relay.example".to_owned()),
                subscription_id: Some("startup-catchup".to_owned()),
                event,
            })
            .await
            .unwrap();
    }
    bob.sync().await.unwrap();

    let consumed = bob_storage
        .key_package_lifecycle(PQ_SUITE)
        .unwrap()
        .expect("bob 0x0020 lifecycle after startup catch-up");
    assert_eq!(
        consumed.current_key_package_ref, consumed.last_consumed_key_package_ref,
        "startup Welcome must consume Bob's 0x0020 KeyPackage"
    );
    assert!(consumed.pending_replacement.is_none());
    let consumed_ref = consumed.current_key_package_ref.clone().unwrap();
    let consumed_at = consumed.last_consumed_at.expect("last_consumed_at").0;
    // Align Bob's manual maintenance clock with the engine's recorded
    // consumption timestamp so wall-clock second boundaries cannot skew the
    // sampled 12-second jitter deadline.
    clock_secs.store(consumed_at, Ordering::SeqCst);
    let sampled_deadline = consumed_at + 12;

    let publishes_before_open = bob_kp_publishes();
    bob_app
        .finish_client_open_network_maintenance(&mut bob)
        .await;
    assert_eq!(
        bob_kp_publishes(),
        publishes_before_open,
        "open-time maintenance must not bypass 5-25s consumption jitter on a consumed 0x0020 KeyPackage"
    );
    assert!(
        !bob.runtime.key_package_network_maintenance_due().unwrap(),
        "consumed 0x0020 KeyPackage waiting on jitter must not be due yet"
    );
    assert_eq!(
        bob.runtime.maintenance_due(&[]).unwrap().at,
        Some(cgka_traits::Timestamp(sampled_deadline)),
        "session maintenance must schedule replacement at the sampled jitter deadline"
    );

    // Just before the sampled deadline: still no replacement published.
    clock_secs.store(sampled_deadline - 1, Ordering::SeqCst);
    bob_app
        .finish_client_open_network_maintenance(&mut bob)
        .await;
    bob.run_due_maintenance().await.unwrap();
    assert_eq!(
        bob_kp_publishes(),
        publishes_before_open,
        "automatic replacement must still wait one second before the sampled deadline"
    );

    // At the sampled deadline: automatic maintenance publishes the replacement.
    clock_secs.store(sampled_deadline, Ordering::SeqCst);
    bob.run_due_maintenance().await.unwrap();
    assert_eq!(
        bob_kp_publishes(),
        publishes_before_open + 1,
        "automatic replacement must publish once the sampled deadline arrives"
    );
    let replaced = bob_storage
        .key_package_lifecycle(PQ_SUITE)
        .unwrap()
        .expect("replaced lifecycle");
    assert_ne!(
        replaced.current_key_package_ref.as_deref(),
        Some(consumed_ref.as_slice()),
        "replacement must rotate the consumed 0x0020 KeyPackage ref"
    );

    // 2. Urgent replacement (expired consumed 0x0020 KeyPackage) still runs
    // immediately on open without waiting for the consumption jitter window.
    invite_bob_from_alice(&alice_app, &mut alice, &bob_id, "startup welcome 2").await;
    let events = relay.published_events.lock().unwrap()[cursor..].to_vec();
    cursor += events.len();
    for event in events
        .into_iter()
        .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
    {
        bob_app
            .inner
            .relay_plane
            .handle_relay_event_for_test(transport_nostr_adapter::NostrRelayEvent {
                endpoint: cgka_traits::TransportEndpoint("wss://relay.example".to_owned()),
                subscription_id: Some("startup-catchup-2".to_owned()),
                event,
            })
            .await
            .unwrap();
    }
    bob.sync().await.unwrap();
    let mut expired = bob_storage
        .key_package_lifecycle(PQ_SUITE)
        .unwrap()
        .expect("consumed lifecycle 2");
    assert_eq!(
        expired.current_key_package_ref,
        expired.last_consumed_key_package_ref
    );
    expired.current_not_after = Some(cgka_traits::Timestamp(sampled_deadline - 1));
    bob_storage
        .put_key_package_lifecycle(PQ_SUITE, &expired)
        .unwrap();
    let publishes_before_urgent = bob_kp_publishes();
    bob_app
        .finish_client_open_network_maintenance(&mut bob)
        .await;
    assert_eq!(
        bob_kp_publishes(),
        publishes_before_urgent + 1,
        "expired consumed 0x0020 KeyPackage must replace immediately on open"
    );

    // 3. Explicit publication still replaces immediately even while waiting on
    // the consumption jitter deadline.
    invite_bob_from_alice(&alice_app, &mut alice, &bob_id, "startup welcome 3").await;
    let events = relay.published_events.lock().unwrap()[cursor..].to_vec();
    for event in events
        .into_iter()
        .filter(|event| event.kind == transport_nostr_peeler::KIND_NIP59_GIFT_WRAP)
    {
        bob_app
            .inner
            .relay_plane
            .handle_relay_event_for_test(transport_nostr_adapter::NostrRelayEvent {
                endpoint: cgka_traits::TransportEndpoint("wss://relay.example".to_owned()),
                subscription_id: Some("startup-catchup-3".to_owned()),
                event,
            })
            .await
            .unwrap();
    }
    bob.sync().await.unwrap();
    let consumed_3 = bob_storage
        .key_package_lifecycle(PQ_SUITE)
        .unwrap()
        .expect("consumed lifecycle 3");
    assert_eq!(
        consumed_3.current_key_package_ref,
        consumed_3.last_consumed_key_package_ref
    );
    clock_secs.store(
        consumed_3.last_consumed_at.expect("last_consumed_at 3").0,
        Ordering::SeqCst,
    );
    let publishes_before_explicit = bob_kp_publishes();
    bob_app
        .finish_client_open_network_maintenance(&mut bob)
        .await;
    assert_eq!(
        bob_kp_publishes(),
        publishes_before_explicit,
        "open-time maintenance still holds off before explicit publish"
    );
    bob.publish_missing_secondary_key_packages().await;
    assert_eq!(
        bob_kp_publishes(),
        publishes_before_explicit + 1,
        "explicit publication must replace a consumed 0x0020 KeyPackage immediately"
    );

    drop(bob);
    drop(alice);
    bob_runtime.shutdown_and_close().await.unwrap();
}

/// Pausing maintenance gates pure background storage-maintenance jobs
/// (`ContentBackfill`, `LegacyPromotion`, `Housekeeping`) across paused 15s
/// watchdog ticks and worker reconnects without tripping watchdog missed-wake
/// alerts, and `resume_maintenance` wakes them and promotes remaining pending
/// legacy rows (`mdk#4625`).
// Needs one thread: Tokio pauses its clock only on a current-thread runtime.
#[tokio::test]
async fn pause_maintenance_gates_background_storage_jobs_and_resumes_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let alice = marmot_account::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        crate::MarmotAppConfig::white_noise().with_device_groups(false),
    )
    .with_test_relay_client(relay);

    // Seed 37 pending legacy `cgka_messages` rows (`openmls_content = -1`,
    // exceeding one 32-row promotion batch) so batch 1 leaves 5 real rows
    // pending when we pause maintenance.
    let mut seed_client = app.client("alice").await.unwrap();
    let group = seed_client
        .create_group("legacy promotion pause", &[])
        .await
        .unwrap()
        .operation
        .expect("selected members create a group");
    drop(seed_client);
    let db_path = app.account_storage_path("alice");
    let signing_keys = app.account_home().load_signing_keys("alice").unwrap();
    let sqlcipher_key = app
        .sqlcipher_key(
            "alice",
            &signing_keys,
            &db_path,
            crate::SqlcipherDatabaseKind::Session,
        )
        .unwrap();
    storage_sqlite::expect_uncounted_writes_for_test(&db_path);
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    storage_sqlite::open_hardened_sqlcipher(
        &conn,
        &sqlcipher_key,
        storage_sqlite::SqlCipherHardening::cipher_only(),
    )
    .unwrap();
    for index in 0u8..37 {
        let mut id = [0u8; 32];
        id[0] = 0x99;
        id[31] = index;
        conn.execute(
            "INSERT INTO cgka_messages (id, group_id, epoch, state, storage_format, record, payload, openmls_content)
             VALUES (?1, ?2, 0, 1, 2, NULL, x'', -1)",
            rusqlite::params![id.as_slice(), group.as_slice()],
        )
        .unwrap();
    }
    let pending_legacy_rows = || -> i64 {
        conn.query_row(
            "SELECT COUNT(*) FROM cgka_messages WHERE openmls_content = -1",
            [],
            |row| row.get(0),
        )
        .unwrap()
    };
    assert_eq!(pending_legacy_rows(), 37);

    // Pause Tokio virtual time before starting the worker and advance in 10ms
    // steps (< 25ms `BACKGROUND_BATCH_PACE`) until startup catch-up finishes
    // and runs batch 1 (32 rows), leaving batch 2 scheduled +25ms ahead with
    // 5 real legacy rows still pending when we pause maintenance.
    tokio::time::pause();
    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    let count = |op| startup_stage_snapshot(&runtime, op).completed;
    let _ = runtime.maintenance_status("alice", &group).await;
    for _ in 0..500 {
        if count(RuntimeOp::WorkerMaintenanceContentBackfill) > 0
            && count(RuntimeOp::WorkerMaintenanceLegacyPromotion) > 0
        {
            break;
        }
        tokio::time::advance(Duration::from_millis(10)).await;
    }
    assert!(
        count(RuntimeOp::WorkerMaintenanceContentBackfill) > 0
            && count(RuntimeOp::WorkerMaintenanceLegacyPromotion) > 0,
        "initial startup storage batch ran"
    );
    assert_eq!(
        pending_legacy_rows(),
        5,
        "batch 1 promoted 32 rows and left 5 legacy rows pending under 25ms pacing"
    );

    runtime.pause_maintenance("alice").await.unwrap();
    tokio::time::resume();
    let backfill_before = count(RuntimeOp::WorkerMaintenanceContentBackfill);
    let promotion_before = count(RuntimeOp::WorkerMaintenanceLegacyPromotion);
    let compaction_before = count(RuntimeOp::WorkerMaintenanceCompaction);

    trigger_worker_reconnect(&runtime, &alice.account_id_hex).await;
    let _ = runtime.maintenance_status("alice", &group).await;

    // Advance virtual time across a full 15s watchdog tick (also past the 25ms
    // batch pace) while 5 real legacy rows remain pending on the paused worker.
    let ticks_before = count(RuntimeOp::WorkerMaintenance);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(15)).await;
    tokio::time::resume();
    timeout(Duration::from_secs(10), async {
        while count(RuntimeOp::WorkerMaintenance) == ticks_before {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("paused worker completes a 15s watchdog tick");
    let _ = runtime.key_package_maintenance_status("alice").await;

    assert_eq!(
        pending_legacy_rows(),
        5,
        "paused maintenance must leave pending legacy rows unpromoted across watchdog ticks"
    );
    assert_eq!(
        count(RuntimeOp::WorkerMaintenanceContentBackfill),
        backfill_before,
        "ContentBackfill must not run on a paused reopened worker"
    );
    assert_eq!(
        count(RuntimeOp::WorkerMaintenanceLegacyPromotion),
        promotion_before,
        "LegacyPromotion must not run on a paused reopened worker"
    );
    assert_eq!(
        count(RuntimeOp::WorkerMaintenanceCompaction),
        compaction_before,
        "Housekeeping must not run on a paused reopened worker"
    );
    for op in [
        RuntimeOp::WatchdogMissedWakeContentBackfill,
        RuntimeOp::WatchdogMissedWakeLegacyPromotion,
        RuntimeOp::WatchdogMissedWakeHousekeeping,
    ] {
        assert_eq!(
            count(op),
            0,
            "paused maintenance must not trip watchdog missed wake for {}",
            op.as_str()
        );
    }

    // Resuming maintenance immediately wakes the gated storage-maintenance jobs
    // and promotes the remaining 5 pending legacy rows.
    runtime.resume_maintenance("alice").await.unwrap();
    timeout(Duration::from_secs(10), async {
        while count(RuntimeOp::WorkerMaintenanceContentBackfill) <= backfill_before
            || count(RuntimeOp::WorkerMaintenanceLegacyPromotion) <= promotion_before
            || count(RuntimeOp::WorkerMaintenanceCompaction) <= compaction_before
            || pending_legacy_rows() > 0
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("resume_maintenance wakes gated background storage jobs and promotes remaining rows");
    assert_eq!(pending_legacy_rows(), 0);

    drop(conn);
    runtime.shutdown_and_close().await.unwrap();
}

/// Pausing maintenance gates compaction and legacy attachment migration, but
/// keeps the user-selected "Keep media" retention sweep running on its hourly
/// deadline so attachments that age past the window while paused still leave
/// `Ready` for `CleanedBySetting` (`mdk#4625`).
// Needs one thread: Tokio pauses its clock only on a current-thread runtime.
#[tokio::test]
async fn pause_maintenance_keeps_hourly_keep_media_expiry_running() {
    let dir = tempfile::tempdir().unwrap();
    marmot_account::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        crate::MarmotAppConfig::white_noise().with_device_groups(false),
    )
    .with_test_relay_client(relay);

    let mut seed_client = app.client("alice").await.unwrap();
    let group = seed_client
        .create_group("keep media pause", &[])
        .await
        .unwrap()
        .operation
        .expect("selected members create a group");
    let group_id_hex = hex::encode(group.as_slice());
    drop(seed_client);

    tokio::time::pause();
    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    let count = |op| startup_stage_snapshot(&runtime, op).completed;
    let _ = runtime.maintenance_status("alice", &group).await;
    // Use paused `sleep` (not `advance`) so Tokio inhibits auto-advance while
    // `WorkerMaintenanceHousekeepingBatch`'s `spawn_blocking` work runs on a
    // real OS thread.
    timeout(Duration::from_secs(5), async {
        while count(RuntimeOp::WorkerMaintenanceHousekeepingBatch) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("startup housekeeping batch must complete before pausing");

    runtime.pause_maintenance("alice").await.unwrap();
    let compaction_before = count(RuntimeOp::WorkerMaintenanceCompaction);
    let batches_before = count(RuntimeOp::WorkerMaintenanceHousekeepingBatch);

    // Seed two retained attachments while maintenance is paused: one whose
    // message timestamp is past the ThirtyDays keep-media window and one fresh
    // attachment whose legacy DB body must remain unmigrated while paused.
    let now = crate::unix_now_seconds();
    let storage = app.account_storage("alice").unwrap();
    let app_storage = storage.app_storage();
    let seed_retained = |msg_id_hex: &str, src_id_hex: &str, received_at: u64, bytes: &[u8]| {
        let (mut reference, _) = crate::media::tests::attachment_worker_fixture(bytes);
        reference.locators = vec![crate::MediaLocator {
            kind: "blossom-v1".into(),
            value: format!("https://media.example/{}", reference.ciphertext_sha256),
        }];
        let tag = vec![
            "imeta".into(),
            format!("v {}", reference.version),
            format!("locator blossom-v1 {}", reference.locators[0].value),
            format!("ciphertext_sha256 {}", reference.ciphertext_sha256),
            format!("plaintext_sha256 {}", reference.plaintext_sha256),
            format!("nonce {}", reference.nonce_hex),
            format!("m {}", reference.media_type),
            format!("filename {}", reference.file_name),
        ];
        app_storage
            .record_app_event(&storage_sqlite::StoredAppEvent {
                group_id_hex: group_id_hex.clone(),
                message_id_hex: msg_id_hex.to_owned(),
                source_message_id_hex: Some(src_id_hex.to_owned()),
                source_epoch: Some(0),
                direction: "received".into(),
                sender: "33".repeat(32),
                plaintext: String::new(),
                kind: 9,
                tags: vec![tag],
                recorded_at: received_at,
                received_at,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
        let demands = app_storage.attachment_worker_demands(16).unwrap();
        let demand = demands
            .into_iter()
            .find(|demand| demand.entry.message_id_hex == msg_id_hex)
            .expect("recorded app event produces an attachment worker demand");
        let digest = crate::media::media_hash_from_reference(&reference).unwrap();
        app_storage
            .request_automatic_acquisition(&demand.group_id_hex, &demand.entry, digest, received_at)
            .unwrap();
        app_storage
            .acknowledge_attachment_worker_demand(&demand)
            .unwrap();
        let asset = app_storage
            .due_attachment_acquisitions(received_at, 1)
            .unwrap()
            .remove(0);
        let job = app_storage
            .claim_attachment_acquisition(&asset, received_at, received_at + 60)
            .unwrap()
            .expect("seeded acquisition must be claimable");
        assert_eq!(
            app_storage
                .complete_attachment_acquisition(&job, bytes, received_at, 10_000_000)
                .unwrap(),
            storage_sqlite::AttachmentPublishResult::Published
        );
    };
    let expired_msg = "11".repeat(32);
    let expired_src = "22".repeat(32);
    let fresh_msg = "44".repeat(32);
    let fresh_src = "55".repeat(32);
    seed_retained(&expired_msg, &expired_src, 10, b"expired attachment bytes");
    seed_retained(&fresh_msg, &fresh_src, now, b"fresh attachment bytes");
    app_storage
        .set_attachment_keep_media(storage_sqlite::AttachmentKeepMedia::ThirtyDays)
        .unwrap();

    assert_eq!(
        app_storage
            .attachment_transfer_status(&group_id_hex, &expired_msg, &expired_src, 0, now, true)
            .unwrap()
            .unwrap()
            .state,
        storage_sqlite::AttachmentTransferState::Ready
    );
    assert_eq!(
        app_storage
            .attachment_transfer_status(&group_id_hex, &fresh_msg, &fresh_src, 0, now, true)
            .unwrap()
            .unwrap()
            .state,
        storage_sqlite::AttachmentTransferState::Ready
    );
    assert!(
        app_storage.legacy_attachment_bytes().unwrap() > 0,
        "fresh attachment starts as a legacy DB body"
    );

    // Cross the hourly Keep-media expiry deadline while maintenance stays
    // paused, then resume Tokio time so the spawned blocking sweep completes.
    tokio::time::advance(Duration::from_secs(3605)).await;
    tokio::time::resume();
    timeout(Duration::from_secs(10), async {
        while count(RuntimeOp::WorkerMaintenanceHousekeepingBatch) <= batches_before {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("hourly keep-media sweep must run while maintenance is paused");
    let _ = runtime.maintenance_status("alice", &group).await;

    assert_eq!(
        app_storage
            .attachment_transfer_status(&group_id_hex, &expired_msg, &expired_src, 0, now, true)
            .unwrap()
            .unwrap()
            .state,
        storage_sqlite::AttachmentTransferState::CleanedBySetting,
        "expired attachment must transition to CleanedBySetting while maintenance is paused"
    );
    assert_eq!(
        app_storage
            .attachment_transfer_status(&group_id_hex, &fresh_msg, &fresh_src, 0, now, true)
            .unwrap()
            .unwrap()
            .state,
        storage_sqlite::AttachmentTransferState::Ready,
        "non-expired attachment must remain Ready"
    );
    assert!(
        app_storage.legacy_attachment_bytes().unwrap() > 0,
        "legacy body migration must stay gated while maintenance is paused"
    );
    assert_eq!(
        count(RuntimeOp::WorkerMaintenanceCompaction),
        compaction_before,
        "database compaction must stay gated while maintenance is paused"
    );
    assert_eq!(
        count(RuntimeOp::WatchdogMissedWakeHousekeeping),
        0,
        "paused hourly keep-media schedule must not trip watchdog missed wake"
    );

    drop(app_storage);
    drop(storage);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_closes_and_drains_moderation_retry_and_unlink_tasks() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = MarmotAppRuntime::new(MarmotApp::with_relay(dir.path(), "wss://relay.example"));
    let (mod_release_tx, mod_release_rx) = oneshot::channel::<()>();
    let (mod_done_tx, mut mod_done_rx) = oneshot::channel::<()>();
    assert!(TrackedRuntimeTasks::spawn(
        &runtime.moderation_retry_tasks,
        async move {
            let _ = mod_release_rx.await;
            let _ = mod_done_tx.send(());
        },
    ));

    let (unlink_release_tx, unlink_release_rx) = oneshot::channel::<()>();
    let (unlink_done_tx, mut unlink_done_rx) = oneshot::channel::<()>();
    let accounts_for_unlink = runtime.accounts.clone();
    assert!(TrackedRuntimeTasks::spawn(
        &runtime.accounts.unlink_tasks,
        async move {
            let _ = unlink_release_rx.await;
            // `worker_transactions` must not be held while `shutdown` drains
            // `unlink_tasks`, or an in-flight `deactivate_account_marking` would
            // deadlock waiting for it.
            assert!(
                accounts_for_unlink.worker_transactions.try_lock().is_ok(),
                "worker_transactions must be released before draining unlink_tasks"
            );
            let _ = unlink_done_tx.send(());
        },
    ));

    let shutdown_runtime = runtime.clone();
    let shutdown = tokio::spawn(async move {
        shutdown_runtime.shutdown().await;
    });

    // Wait until shutdown closes moderation_retry_tasks and blocks on the tracked task.
    timeout(Duration::from_secs(5), async {
        while runtime
            .moderation_retry_tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .accepting
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("shutdown should close moderation_retry_tasks");
    assert!(!shutdown.is_finished());
    assert!(!TrackedRuntimeTasks::spawn(
        &runtime.moderation_retry_tasks,
        async {},
    ));
    let _ = mod_release_tx.send(());

    // Wait until shutdown closes unlink_tasks and blocks on the tracked unlink task.
    timeout(Duration::from_secs(5), async {
        while runtime
            .accounts
            .unlink_tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .accepting
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("shutdown should close unlink_tasks");
    assert!(!shutdown.is_finished());
    assert!(!TrackedRuntimeTasks::spawn(
        &runtime.accounts.unlink_tasks,
        async {},
    ));
    let _ = unlink_release_tx.send(());

    timeout(Duration::from_secs(5), shutdown)
        .await
        .expect("runtime shutdown should complete after releasing tracked tasks")
        .expect("shutdown task should not panic");
    assert!(mod_done_rx.try_recv().is_ok());
    assert!(unlink_done_rx.try_recv().is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_closes_and_drains_conversation_window_acquire_tasks() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = MarmotAppRuntime::new(MarmotApp::with_relay(dir.path(), "wss://relay.example"));
    let manager = runtime.accounts.clone();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let (done_tx, mut done_rx) = oneshot::channel::<()>();
    let manager_for_task = manager.clone();
    assert!(TrackedRuntimeTasks::spawn(
        &manager.conversation_window_acquire_tasks,
        async move {
            let _ = release_rx.await;
            // `conversation_window_acquire_tasks` call `worker_lane` -> `reconcile`,
            // which acquires `worker_transactions`; shutdown must drain them first.
            assert!(
                manager_for_task.worker_transactions.try_lock().is_ok(),
                "worker_transactions must not be held while draining conversation_window_acquire_tasks"
            );
            let _ = done_tx.send(());
        },
    ));

    let shutdown_manager = manager.clone();
    let shutdown = tokio::spawn(async move {
        shutdown_manager.shutdown().await;
    });

    timeout(Duration::from_secs(5), async {
        while manager
            .conversation_window_acquire_tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .accepting
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("shutdown should close conversation_window_acquire_tasks");
    assert!(!shutdown.is_finished());
    assert!(!TrackedRuntimeTasks::spawn(
        &manager.conversation_window_acquire_tasks,
        async {},
    ));

    let _ = release_tx.send(());
    timeout(Duration::from_secs(5), shutdown)
        .await
        .expect("manager shutdown should complete after releasing acquire task")
        .expect("shutdown task should not panic");
    assert!(done_rx.try_recv().is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_drains_real_moderation_retry_and_unlink_spawns_even_while_report_work_lock_is_held()
 {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relays_and_config(
        dir.path(),
        vec!["wss://relay.example".into()],
        crate::MarmotAppConfig::white_noise(),
    );
    let recipient = nostr::prelude::Keys::generate().public_key().to_hex();
    let reported = nostr::prelude::Keys::generate().public_key().to_hex();
    app.set_moderation_report_config(Some(crate::ModerationReportConfig {
        recipient_pubkey: recipient,
        relays: vec!["wss://reports.example.com".into()],
    }))
    .unwrap();
    struct OfflineModerationPublisher;

    #[async_trait::async_trait]
    impl transport_nostr_adapter::NostrRelayClient for OfflineModerationPublisher {
        async fn subscribe(
            &self,
            _subscription: transport_nostr_adapter::NostrSubscription,
        ) -> Result<(), cgka_traits::TransportAdapterError> {
            Ok(())
        }

        async fn unsubscribe(
            &self,
            _subscription: transport_nostr_adapter::NostrSubscription,
        ) -> Result<(), cgka_traits::TransportAdapterError> {
            Ok(())
        }

        async fn unsubscribe_account(
            &self,
            _account_id: &cgka_traits::MemberId,
            _replacements: &[transport_nostr_adapter::NostrSubscription],
        ) -> Result<(), cgka_traits::TransportAdapterError> {
            Ok(())
        }

        async fn publish_event(
            &self,
            _endpoints: &[cgka_traits::TransportEndpoint],
            _event: &transport_nostr_peeler::NostrTransportEvent,
            _required_acks: usize,
        ) -> Result<transport_nostr_adapter::NostrPublishOutcome, cgka_traits::TransportAdapterError>
        {
            Ok(transport_nostr_adapter::NostrPublishOutcome::default())
        }
    }

    // OfflineModerationPublisher returns zero acknowledgements, so
    // submit_moderation_report stages a real pending report in SQLite.
    app.install_moderation_report_publisher_for_test(Arc::new(OfflineModerationPublisher));
    let runtime = MarmotAppRuntime::new(app.clone());
    let outcome = runtime
        .submit_moderation_report(
            "alice",
            &reported,
            crate::ReportReason::Spam,
            "queued for retry",
            crate::ModerationReportOrigin::Report,
        )
        .await
        .unwrap();
    assert_ne!(outcome.status, crate::ModerationReportStatus::Published);
    assert!(app.has_pending_moderation_reports("alice"));

    // Hold the per-account moderation `work` lock (as a pending submission
    // awaiting an external signer would), then trigger the real background
    // retry and unlink spawn paths.
    let slot = app.account_context("alice").moderation_reports.clone();
    let _work_guard = slot.lock_work_for_test().await;
    runtime.spawn_moderation_report_retries();
    let (unlinked_tx, unlinked_rx) = oneshot::channel();
    runtime.accounts.deactivate_when_unlinked(
        account.account_id_hex.clone(),
        account.label.clone(),
        unlinked_rx,
    );

    let mod_abort = {
        let tasks = runtime
            .moderation_retry_tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert_eq!(
            tasks.handles.len(),
            1,
            "spawn_moderation_report_retries must track its spawned retry task"
        );
        tasks.handles[0].abort_handle()
    };
    let unlink_abort = {
        let tasks = runtime
            .accounts
            .unlink_tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert_eq!(
            tasks.handles.len(),
            1,
            "deactivate_when_unlinked must track its spawned unlink task"
        );
        tasks.handles[0].abort_handle()
    };
    assert!(!mod_abort.is_finished());
    assert!(!unlink_abort.is_finished());

    // Dropping the worker's unlinked sender mirrors worker exit during shutdown;
    // `_work_guard` stays held across the entire shutdown call to prove the
    // moderation retry breaks out of `slot.work.lock()` on `runtime_stopping`.
    drop(unlinked_tx);
    timeout(Duration::from_secs(5), runtime.shutdown())
        .await
        .expect("shutdown must not hang while moderation report work lock is held");
    assert!(mod_abort.is_finished());
    assert!(unlink_abort.is_finished());
    drop(_work_guard);
}

/// mdk#4161: a receive-session reconnect must carry `upload_holds` across the
/// reopened client so scheduled maintenance does not rotate the group's epoch
/// mid-upload and force a duplicate upload; once the upload finishes,
/// maintenance runs normally.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_hold_survives_worker_reconnect_and_runs_maintenance_afterward() {
    use crate::client::upload_cleanup_tests::{EndpointReplies, UploadGate, gated_upload_endpoint};
    use cgka_traits::storage::GroupStorage;
    use std::sync::atomic::Ordering;

    let dir = tempfile::tempdir().expect("tempdir");
    let home = marmot_account::AccountHome::open(dir.path());
    let alice = home.create_account("alice").expect("create alice");
    let relay = crate::tests::limited_relay::app_relay_builder().build();
    relay.run().await.expect("start relay");
    let relay_url = relay.url().await.to_string();
    let gate = Arc::new(UploadGate::default());
    let (upload_url, puts, server) =
        gated_upload_endpoint(Some(gate.clone()), EndpointReplies::default()).await;
    let clock = crate::test_support::ManualSessionClock::from_system_now();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        &relay_url,
        crate::MarmotAppConfig::white_noise()
            .with_deployment(crate::MarmotDeployment {
                new_group_media_endpoints: vec![upload_url.clone()],
                ..crate::MarmotDeployment::neutral()
            })
            .with_allow_loopback_relay_endpoints(true)
            .with_allow_loopback_blob_endpoints(true)
            .with_device_groups(false),
    )
    .with_session_clock_for_test(clock.clone());
    let mut client = app.client("alice").await.expect("open alice");
    let group = client
        .create_group("upload hold reconnect", &[])
        .await
        .expect("create group")
        .operation
        .expect("eligible fixture members");
    client.run_due_maintenance().await.expect("initial maint");
    client.runtime.schedule_manual_self_update(&group).unwrap();
    let mut periodic_ob = client
        .runtime
        .maintenance_obligations_for_group(&group)
        .unwrap()
        .remove(0);
    periodic_ob.trigger = cgka_traits::MaintenanceTrigger::Periodic;
    periodic_ob.phase = cgka_traits::MaintenancePhase::Jitter;
    periodic_ob.not_before = Some(cgka_traits::Timestamp(
        (clock.wall_ms() / 1_000).saturating_add(60),
    ));
    client
        .runtime
        .session()
        .put_maintenance_obligation(&periodic_ob)
        .unwrap();
    let epoch_before = client.runtime.group_record(&group).unwrap().epoch.0;
    drop(client);

    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.accounts().reconcile().await.expect("alice starts");
    let count = |operation| startup_stage_snapshot(&runtime, operation).completed;
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while count(RuntimeOp::WorkerMaintenance) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("startup maintenance completed");
    assert_eq!(
        app.account_storage("alice")
            .unwrap()
            .get_group(&group)
            .unwrap()
            .epoch
            .0,
        epoch_before,
        "startup maintenance must not rotate before not_before"
    );

    let entered = gate.entered.notified();
    let upload_runtime = runtime.clone();
    let upload_group = group.clone();
    let upload_url_req = upload_url.clone();
    let upload_task = tokio::spawn(async move {
        upload_runtime
            .upload_media(
                "alice",
                &upload_group,
                crate::MediaUploadRequest {
                    attachments: vec![crate::MediaUploadAttachmentRequest {
                        file_name: "reconnect-held.bin".into(),
                        media_type: "application/octet-stream".into(),
                        plaintext: vec![7; 1024],
                        dim: None,
                        thumbhash: None,
                    }],
                    caption: None,
                    send: true,
                    blossom_server: Some(upload_url_req),
                    message_tags: Vec::new(),
                },
            )
            .await
    });
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, entered)
        .await
        .expect("upload entered PUT gate");

    // Advance the session clock so the periodic rotation is now due while the
    // upload is in flight, then force a receive-session reconnect so the
    // reopened client runs `Schedule::opened()` maintenance immediately.
    clock.advance_secs(61);
    let reopens_before = count(RuntimeOp::WorkerReopen);
    let maint_before = count(RuntimeOp::WorkerMaintenance);
    trigger_worker_reconnect(&runtime, &alice.account_id_hex).await;
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while count(RuntimeOp::WorkerReopen) <= reopens_before
            || count(RuntimeOp::WorkerMaintenance) <= maint_before
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("worker reopened and ran scheduled maintenance");

    // Drive due maintenance explicitly on the reopened worker to ensure the
    // hold is actively checked after reconnect rather than relying on an
    // earlier watchdog tick.
    runtime
        .run_due_maintenance("alice")
        .await
        .expect("run due maintenance on reopened worker");

    assert_eq!(
        app.account_storage("alice")
            .unwrap()
            .get_group(&group)
            .unwrap()
            .epoch
            .0,
        epoch_before,
        "upload hold must survive reconnect and hold scheduled periodic rotation"
    );
    assert_eq!(
        puts.load(Ordering::SeqCst),
        1,
        "in-flight upload must not have been forced to re-upload during reconnect"
    );

    // Release the upload and confirm it finishes once without re-uploading, and
    // that the held periodic rotation runs right afterwards.
    gate.release.add_permits(1);
    let uploaded = timeout(ACCOUNT_OPEN_TEST_DEADLINE, upload_task)
        .await
        .expect("upload task finished")
        .expect("upload task joined")
        .expect("upload succeeded");
    assert!(uploaded.sent.is_some());
    assert_eq!(
        puts.load(Ordering::SeqCst),
        1,
        "file must upload exactly once across reconnect"
    );

    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        loop {
            if app
                .account_storage("alice")
                .unwrap()
                .get_group(&group)
                .unwrap()
                .epoch
                .0
                == epoch_before + 1
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("held periodic rotation must run after upload finishes");

    server.abort();
    runtime.shutdown_and_close().await.unwrap();
}

/// mdk#4161: a user-requested rotation marker (`requested_rotations`) on a
/// pre-existing non-`Manual` obligation must also survive receive-session
/// reconnect so the rotation still bypasses an active upload hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requested_rotation_marker_survives_worker_reconnect() {
    use crate::client::upload_cleanup_tests::{EndpointReplies, UploadGate, gated_upload_endpoint};
    use cgka_traits::storage::GroupStorage;

    let dir = tempfile::tempdir().expect("tempdir");
    let home = marmot_account::AccountHome::open(dir.path());
    let alice = home.create_account("alice").expect("create alice");
    let relay = crate::tests::limited_relay::app_relay_builder().build();
    relay.run().await.expect("start relay");
    let relay_url = relay.url().await.to_string();
    let gate = Arc::new(UploadGate::default());
    let (upload_url, _puts, server) =
        gated_upload_endpoint(Some(gate.clone()), EndpointReplies::default()).await;
    let clock = crate::test_support::ManualSessionClock::from_system_now();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        &relay_url,
        crate::MarmotAppConfig::white_noise()
            .with_deployment(crate::MarmotDeployment {
                new_group_media_endpoints: vec![upload_url.clone()],
                ..crate::MarmotDeployment::neutral()
            })
            .with_allow_loopback_relay_endpoints(true)
            .with_allow_loopback_blob_endpoints(true)
            .with_device_groups(false),
    )
    .with_session_clock_for_test(clock.clone());
    let mut client = app.client("alice").await.expect("open alice");
    let group = client
        .create_group("requested rotation reconnect", &[])
        .await
        .expect("create group")
        .operation
        .expect("eligible fixture members");
    client.run_due_maintenance().await.expect("initial maint");
    client.runtime.schedule_manual_self_update(&group).unwrap();
    let mut post_join_ob = client
        .runtime
        .maintenance_obligations_for_group(&group)
        .unwrap()
        .remove(0);
    post_join_ob.trigger = cgka_traits::MaintenanceTrigger::PostJoin;
    post_join_ob.phase = cgka_traits::MaintenancePhase::Jitter;
    post_join_ob.not_before = Some(cgka_traits::Timestamp(
        (clock.wall_ms() / 1_000).saturating_add(60),
    ));
    client
        .runtime
        .session()
        .put_maintenance_obligation(&post_join_ob)
        .unwrap();
    let epoch_before = client.runtime.group_record(&group).unwrap().epoch.0;
    drop(client);

    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.accounts().reconcile().await.expect("alice starts");
    runtime.pause_maintenance("alice").await.unwrap();
    clock.advance_secs(61);
    assert_eq!(
        app.account_storage("alice")
            .unwrap()
            .get_group(&group)
            .unwrap()
            .epoch
            .0,
        epoch_before,
        "startup maintenance must not have rotated the future-dated PostJoin obligation"
    );

    let entered = gate.entered.notified();
    let upload_runtime = runtime.clone();
    let upload_group = group.clone();
    let upload_url_req = upload_url.clone();
    let upload_task = tokio::spawn(async move {
        upload_runtime
            .upload_media(
                "alice",
                &upload_group,
                crate::MediaUploadRequest {
                    attachments: vec![crate::MediaUploadAttachmentRequest {
                        file_name: "manual-rotation.bin".into(),
                        media_type: "application/octet-stream".into(),
                        plaintext: vec![9; 1024],
                        dim: None,
                        thumbhash: None,
                    }],
                    caption: None,
                    send: false,
                    blossom_server: Some(upload_url_req),
                    message_tags: Vec::new(),
                },
            )
            .await
    });
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, entered)
        .await
        .expect("upload entered PUT gate");

    // User asks for a rotation while the PostJoin obligation already exists:
    // the obligation keeps trigger=PostJoin and `requested_rotations` records
    // its id. Reconnect while maintenance is paused, then resume and verify the
    // rotation still bypasses the active upload hold.
    runtime
        .schedule_manual_self_update("alice", &group)
        .await
        .expect("schedule manual rotation");
    let count = |operation| startup_stage_snapshot(&runtime, operation).completed;
    let reopens_before = count(RuntimeOp::WorkerReopen);
    trigger_worker_reconnect(&runtime, &alice.account_id_hex).await;
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while count(RuntimeOp::WorkerReopen) <= reopens_before {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("worker reopened");
    assert_eq!(
        app.account_storage("alice")
            .unwrap()
            .get_group(&group)
            .unwrap()
            .epoch
            .0,
        epoch_before,
        "paused rotation must still be at epoch_before right before resuming after reconnect"
    );

    runtime.resume_maintenance("alice").await.unwrap();
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        loop {
            if app
                .account_storage("alice")
                .unwrap()
                .get_group(&group)
                .unwrap()
                .epoch
                .0
                == epoch_before + 1
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("user-requested rotation marker must survive reconnect and bypass active upload hold");

    gate.release.add_permits(2);
    let _ = timeout(ACCOUNT_OPEN_TEST_DEADLINE, upload_task).await;
    server.abort();
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_across_real_worker_reconnect_emits_audit_row_and_respects_opt_out() {
    use crate::client::upload_cleanup_tests::{EndpointReplies, UploadGate, gated_upload_endpoint};
    use marmot_forensics::ForensicRecorder as _;

    for opt_out_across_reconnect in [false, true] {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = marmot_account::AccountHome::open(dir.path());
        let alice = home.create_account("alice").expect("create alice");
        let relay = crate::tests::limited_relay::app_relay_builder().build();
        relay.run().await.expect("start relay");
        let relay_url = relay.url().await.to_string();
        let gate = Arc::new(UploadGate::default());
        let (upload_url, _puts, server) =
            gated_upload_endpoint(Some(gate.clone()), EndpointReplies::default()).await;
        let app = MarmotApp::with_relay_and_config(
            dir.path(),
            &relay_url,
            crate::MarmotAppConfig::white_noise()
                .with_deployment(crate::MarmotDeployment {
                    new_group_media_endpoints: vec![upload_url.clone()],
                    ..crate::MarmotDeployment::neutral()
                })
                .with_allow_loopback_relay_endpoints(true)
                .with_allow_loopback_blob_endpoints(true)
                .with_device_groups(false),
        );
        app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
            .unwrap();
        let mut client = app.client("alice").await.expect("open alice");
        let group = client
            .create_group("upload audit reconnect", &[])
            .await
            .expect("create group")
            .operation
            .expect("eligible fixture members");
        drop(client);

        let runtime = MarmotAppRuntime::new(app.clone());
        runtime.accounts().reconcile().await.expect("alice starts");
        let audit_path = app
            .audit_recorder_slot("alice")
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .and_then(|weak| weak.upgrade())
            .and_then(|rec| rec.audit_log_path())
            .expect("live worker opens v5 audit log");

        let entered = gate.entered.notified();
        let upload_runtime = runtime.clone();
        let upload_group = group.clone();
        let upload_url_req = upload_url.clone();
        let upload_task = tokio::spawn(async move {
            upload_runtime
                .upload_media(
                    "alice",
                    &upload_group,
                    crate::MediaUploadRequest {
                        attachments: vec![crate::MediaUploadAttachmentRequest {
                            file_name: "upload-reconnect-audit.bin".into(),
                            media_type: "application/octet-stream".into(),
                            plaintext: vec![9; 1024],
                            dim: None,
                            thumbhash: None,
                        }],
                        caption: None,
                        send: true,
                        blossom_server: Some(upload_url_req),
                        message_tags: Vec::new(),
                    },
                )
                .await
        });
        timeout(ACCOUNT_OPEN_TEST_DEADLINE, entered)
            .await
            .expect("upload entered PUT gate");

        if opt_out_across_reconnect {
            // Enter reconnect FIRST so the opt-out happens while the sink is
            // actively in `MediaAuditSinkState::Reconnecting`, then let the
            // upload complete while reconnecting before waking reopen.
            let mut events = runtime.subscribe();
            runtime
                .shared_services()
                .relay_plane()
                .simulate_notification_consumer_exit_for_test();
            timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
                loop {
                    match events.recv().await {
                        Ok(MarmotAppEvent::AccountError(error))
                            if error.account_id_hex == alice.account_id_hex
                                && error.message.starts_with("runtime receive failed") =>
                        {
                            break;
                        }
                        Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            panic!("runtime events closed before receive failure");
                        }
                    }
                }
            })
            .await
            .expect("consumer exit triggers reconnect loop");
            timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
                while app
                    .audit_recorder_slot("alice")
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .is_some()
                {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("old audit recorder closed for reconnect");
            runtime
                .set_audit_log_settings(crate::AuditLogSettings { enabled: false })
                .await
                .unwrap();
        } else {
            // Trigger a real receive-session reconnect while the upload is in flight.
            trigger_worker_reconnect(&runtime, &alice.account_id_hex).await;
        }

        gate.release.add_permits(1);
        let uploaded = timeout(ACCOUNT_OPEN_TEST_DEADLINE, upload_task)
            .await
            .expect("upload task finished")
            .expect("upload task joined")
            .expect("upload succeeded");
        assert!(uploaded.sent.is_some());

        server.abort();
        runtime.shutdown_and_close().await.unwrap();

        let upload_rows: Vec<serde_json::Value> = std::fs::read_to_string(&audit_path)
            .unwrap()
            .lines()
            .map(|line| {
                marmot_forensics::v5::Record::from_json(line.as_bytes()).unwrap();
                serde_json::from_str::<serde_json::Value>(line).unwrap()
            })
            .filter(|v| v["event"]["type"] == "attachment_upload_outcome")
            .collect();
        if opt_out_across_reconnect {
            assert!(
                upload_rows.is_empty(),
                "opt-out across reconnect must emit zero upload audit rows: {upload_rows:#?}"
            );
        } else {
            assert_eq!(
                upload_rows.len(),
                1,
                "upload finishing after real worker reconnect must emit exactly one audit row: {upload_rows:#?}"
            );
            let expected_endpoint =
                marmot_forensics::v5::EndpointRef::from_normalized_url(&upload_url).unwrap();
            assert_eq!(upload_rows[0]["event"]["outcome"], "succeeded");
            assert_eq!(upload_rows[0]["event"]["http_status_class"], "2xx");
            assert_eq!(
                upload_rows[0]["event"]["endpoint_ref"],
                expected_endpoint.as_str()
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_finishing_during_reconnect_backoff_flushes_on_graceful_shutdown() {
    use crate::client::upload_cleanup_tests::{EndpointReplies, UploadGate, gated_upload_endpoint};
    use marmot_forensics::ForensicRecorder as _;

    for opt_out_before_shutdown in [false, true] {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = marmot_account::AccountHome::open(dir.path());
        let alice = home.create_account("alice").expect("create alice");
        let relay = crate::tests::limited_relay::app_relay_builder().build();
        relay.run().await.expect("start relay");
        let relay_url = relay.url().await.to_string();
        let gate = Arc::new(UploadGate::default());
        let (upload_url, _puts, server) =
            gated_upload_endpoint(Some(gate.clone()), EndpointReplies::default()).await;
        let app = MarmotApp::with_relay_and_config(
            dir.path(),
            &relay_url,
            crate::MarmotAppConfig::white_noise()
                .with_deployment(crate::MarmotDeployment {
                    new_group_media_endpoints: vec![upload_url.clone()],
                    ..crate::MarmotDeployment::neutral()
                })
                .with_allow_loopback_relay_endpoints(true)
                .with_allow_loopback_blob_endpoints(true)
                .with_device_groups(false),
        );
        app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
            .unwrap();
        let mut client = app.client("alice").await.expect("open alice");
        let group = client
            .create_group("upload reconnect shutdown", &[])
            .await
            .expect("create group")
            .operation
            .expect("eligible fixture members");
        drop(client);

        let runtime = MarmotAppRuntime::new(app.clone());
        runtime.accounts().reconcile().await.expect("alice starts");
        let audit_path = app
            .audit_recorder_slot("alice")
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .and_then(|weak| weak.upgrade())
            .and_then(|rec| rec.audit_log_path())
            .expect("live worker opens v5 audit log");
        let worker_tasks = runtime
            .accounts
            .workers
            .lock()
            .await
            .get(&alice.account_id_hex)
            .expect("worker running")
            .tasks
            .clone();

        let entered = gate.entered.notified();
        let upload_runtime = runtime.clone();
        let upload_group = group.clone();
        let upload_url_req = upload_url.clone();
        let upload_task = tokio::spawn(async move {
            upload_runtime
                .upload_media(
                    "alice",
                    &upload_group,
                    crate::MediaUploadRequest {
                        attachments: vec![crate::MediaUploadAttachmentRequest {
                            file_name: "upload-backoff-shutdown.bin".into(),
                            media_type: "application/octet-stream".into(),
                            plaintext: vec![5; 1024],
                            dim: None,
                            thumbhash: None,
                        }],
                        caption: None,
                        send: true,
                        blossom_server: Some(upload_url_req),
                        message_tags: Vec::new(),
                    },
                )
                .await
        });
        timeout(ACCOUNT_OPEN_TEST_DEADLINE, entered)
            .await
            .expect("upload entered PUT gate");

        // Force the worker into reconnect backoff and wait until the old
        // client's recorder is closed while no replacement client has opened.
        let reopens_before = startup_stage_snapshot(&runtime, RuntimeOp::WorkerReopen).completed;
        let mut events = runtime.subscribe();
        runtime
            .shared_services()
            .relay_plane()
            .simulate_notification_consumer_exit_for_test();
        timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
            loop {
                match events.recv().await {
                    Ok(MarmotAppEvent::AccountError(error))
                        if error.account_id_hex == alice.account_id_hex
                            && error.message.starts_with("runtime receive failed") =>
                    {
                        break;
                    }
                    Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        panic!("runtime events closed before receive failure");
                    }
                }
            }
        })
        .await
        .expect("consumer exit triggers reconnect loop");
        timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
            while app
                .audit_recorder_slot("alice")
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_some()
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("old audit recorder closed for reconnect");

        // Let the upload task complete while the worker is still in reconnect
        // backoff (before any replacement client opens).
        assert!(
            worker_tasks.in_flight_count() >= 1,
            "upload task must be running on media_http.tasks before releasing gate"
        );
        gate.release.add_permits(1);
        timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
            while worker_tasks.in_flight_count() > 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("in-flight upload task finished during reconnect backoff");
        assert_eq!(
            startup_stage_snapshot(&runtime, RuntimeOp::WorkerReopen).completed,
            reopens_before,
            "replacement client must not have opened yet"
        );

        if opt_out_before_shutdown {
            app.set_audit_log_settings(crate::AuditLogSettings { enabled: false })
                .unwrap();
        }
        // Gracefully shut down during reconnect backoff before any replacement
        // client opens (keeping storage and root ownership open for the flush).
        runtime.shutdown().await;
        let _ = timeout(ACCOUNT_OPEN_TEST_DEADLINE, upload_task).await;
        server.abort();

        assert_eq!(
            startup_stage_snapshot(&runtime, RuntimeOp::WorkerReopen).completed,
            reopens_before,
            "shutdown during reconnect backoff must exit without opening a replacement client"
        );
        let parsed: Vec<serde_json::Value> = std::fs::read_to_string(&audit_path)
            .unwrap()
            .lines()
            .map(|line| {
                marmot_forensics::v5::Record::from_json(line.as_bytes()).unwrap();
                serde_json::from_str::<serde_json::Value>(line).unwrap()
            })
            .collect();
        let upload_rows: Vec<&serde_json::Value> = parsed
            .iter()
            .filter(|v| v["event"]["type"] == "attachment_upload_outcome")
            .collect();
        if opt_out_before_shutdown {
            assert!(
                upload_rows.is_empty(),
                "opt-out before reconnect backoff shutdown must flush zero rows: {upload_rows:#?}"
            );
        } else {
            assert_eq!(
                upload_rows.len(),
                1,
                "graceful shutdown during reconnect backoff must flush buffered upload row: {upload_rows:#?}"
            );
            let expected_endpoint =
                marmot_forensics::v5::EndpointRef::from_normalized_url(&upload_url).unwrap();
            assert_eq!(upload_rows[0]["event"]["outcome"], "succeeded");
            assert_eq!(upload_rows[0]["event"]["http_status_class"], "2xx");
            assert_eq!(
                upload_rows[0]["event"]["endpoint_ref"],
                expected_endpoint.as_str()
            );
            assert_eq!(
                parsed.last().unwrap()["event"]["type"],
                "recording_session_stopped"
            );
        }
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_during_reconnect_off_then_on_emits_zero_rows_on_reopen_and_shutdown() {
    use crate::client::upload_cleanup_tests::{EndpointReplies, UploadGate, gated_upload_endpoint};
    use marmot_forensics::ForensicRecorder as _;

    for shutdown_during_backoff in [false, true] {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = marmot_account::AccountHome::open(dir.path());
        let alice = home.create_account("alice").expect("create alice");
        let relay = crate::tests::limited_relay::app_relay_builder().build();
        relay.run().await.expect("start relay");
        let relay_url = relay.url().await.to_string();
        let gate = Arc::new(UploadGate::default());
        let (upload_url, _puts, server) =
            gated_upload_endpoint(Some(gate.clone()), EndpointReplies::default()).await;
        let app = MarmotApp::with_relay_and_config(
            dir.path(),
            &relay_url,
            crate::MarmotAppConfig::white_noise()
                .with_deployment(crate::MarmotDeployment {
                    new_group_media_endpoints: vec![upload_url.clone()],
                    ..crate::MarmotDeployment::neutral()
                })
                .with_allow_loopback_relay_endpoints(true)
                .with_allow_loopback_blob_endpoints(true)
                .with_device_groups(false),
        );
        app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
            .unwrap();
        let mut client = app.client("alice").await.expect("open alice");
        let group = client
            .create_group("upload reconnect toggle", &[])
            .await
            .expect("create group")
            .operation
            .expect("eligible fixture members");
        drop(client);

        let runtime = MarmotAppRuntime::new(app.clone());
        runtime.accounts().reconcile().await.expect("alice starts");
        let audit_path = app
            .audit_recorder_slot("alice")
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .and_then(|weak| weak.upgrade())
            .and_then(|rec| rec.audit_log_path())
            .expect("live worker opens v5 audit log");
        let (worker_tasks, worker_commands) = {
            let workers = runtime.accounts.workers.lock().await;
            let worker = workers.get(&alice.account_id_hex).expect("worker running");
            (worker.tasks.clone(), worker.commands.clone())
        };

        let entered = gate.entered.notified();
        let upload_runtime = runtime.clone();
        let upload_group = group.clone();
        let upload_url_req = upload_url.clone();
        let upload_task = tokio::spawn(async move {
            upload_runtime
                .upload_media(
                    "alice",
                    &upload_group,
                    crate::MediaUploadRequest {
                        attachments: vec![crate::MediaUploadAttachmentRequest {
                            file_name: "upload-toggle-reconnect.bin".into(),
                            media_type: "application/octet-stream".into(),
                            plaintext: vec![7; 1024],
                            dim: None,
                            thumbhash: None,
                        }],
                        caption: None,
                        send: true,
                        blossom_server: Some(upload_url_req),
                        message_tags: Vec::new(),
                    },
                )
                .await
        });
        timeout(ACCOUNT_OPEN_TEST_DEADLINE, entered)
            .await
            .expect("upload entered PUT gate");

        let reopens_before = startup_stage_snapshot(&runtime, RuntimeOp::WorkerReopen).completed;
        let mut events = runtime.subscribe();
        runtime
            .shared_services()
            .relay_plane()
            .simulate_notification_consumer_exit_for_test();
        timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
            loop {
                match events.recv().await {
                    Ok(MarmotAppEvent::AccountError(error))
                        if error.account_id_hex == alice.account_id_hex
                            && error.message.starts_with("runtime receive failed") =>
                    {
                        break;
                    }
                    Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        panic!("runtime events closed before receive failure");
                    }
                }
            }
        })
        .await
        .expect("consumer exit triggers reconnect loop");
        timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
            while app
                .audit_recorder_slot("alice")
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_some()
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("old audit recorder closed for reconnect");

        // Disable audit logging during reconnect backoff, let the upload finish
        // while opted out, then re-enable logging before reopen or shutdown.
        app.set_audit_log_settings(crate::AuditLogSettings { enabled: false })
            .unwrap();
        gate.release.add_permits(1);
        timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
            while worker_tasks.in_flight_count() > 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("upload task finished during opt-out");
        assert_eq!(
            startup_stage_snapshot(&runtime, RuntimeOp::WorkerReopen).completed,
            reopens_before,
            "replacement client must not have opened yet"
        );
        app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
            .unwrap();

        if !shutdown_during_backoff {
            // Wake the worker out of reconnect backoff so the replacement
            // client opens with audit logging re-enabled and settles the upload.
            let (respond, _rx) = oneshot::channel();
            let _ =
                worker_commands.try_send(LifecycleCommand::ConnectivityRestored { respond }.into());
            let uploaded = timeout(ACCOUNT_OPEN_TEST_DEADLINE, upload_task)
                .await
                .expect("upload finished after reopen")
                .expect("upload task joined")
                .expect("upload succeeded");
            assert!(uploaded.sent.is_some());
            assert!(
                startup_stage_snapshot(&runtime, RuntimeOp::WorkerReopen).completed
                    > reopens_before,
                "replacement client must have reopened"
            );
            runtime.shutdown().await;
        } else {
            runtime.shutdown().await;
            let _ = timeout(ACCOUNT_OPEN_TEST_DEADLINE, upload_task).await;
        }
        server.abort();

        let upload_rows: Vec<serde_json::Value> = std::fs::read_to_string(&audit_path)
            .unwrap()
            .lines()
            .map(|line| {
                marmot_forensics::v5::Record::from_json(line.as_bytes()).unwrap();
                serde_json::from_str::<serde_json::Value>(line).unwrap()
            })
            .filter(|v| v["event"]["type"] == "attachment_upload_outcome")
            .collect();
        assert!(
            upload_rows.is_empty(),
            "off-then-on toggle during reconnect (shutdown={shutdown_during_backoff}) must emit zero upload rows: {upload_rows:#?}"
        );
        runtime.shutdown_and_close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_and_close_stays_close_first_with_held_recorder_slot_and_second_runtime_acquires_root()
 {
    use crate::client::upload_cleanup_tests::{EndpointReplies, UploadGate, gated_upload_endpoint};
    use marmot_forensics::ForensicRecorder as _;

    let dir = tempfile::tempdir().expect("tempdir");
    let home = marmot_account::AccountHome::open(dir.path());
    let alice = home.create_account("alice").expect("create alice");
    let relay = crate::tests::limited_relay::app_relay_builder().build();
    relay.run().await.expect("start relay");
    let relay_url = relay.url().await.to_string();
    let gate = Arc::new(UploadGate::default());
    let (upload_url, _puts, server) =
        gated_upload_endpoint(Some(gate.clone()), EndpointReplies::default()).await;
    let config = crate::MarmotAppConfig::white_noise()
        .with_deployment(crate::MarmotDeployment {
            new_group_media_endpoints: vec![upload_url.clone()],
            ..crate::MarmotDeployment::neutral()
        })
        .with_allow_loopback_relay_endpoints(true)
        .with_allow_loopback_blob_endpoints(true)
        .with_device_groups(false);

    let app1 = MarmotApp::try_with_relays_and_account_home_and_config(
        dir.path(),
        vec![relay_url.clone()],
        marmot_account::AccountHome::open(dir.path()),
        config.clone(),
    )
    .expect("first runtime acquires exclusive root lease");
    app1.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();
    let mut client = app1.client("alice").await.expect("open alice");
    let group = client
        .create_group("root lease flush", &[])
        .await
        .expect("create group")
        .operation
        .expect("eligible fixture members");
    drop(client);

    let runtime1 = MarmotAppRuntime::new(app1.clone());
    runtime1.accounts().reconcile().await.expect("alice starts");
    let audit_path = app1
        .audit_recorder_slot("alice")
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_ref()
        .and_then(|weak| weak.upgrade())
        .and_then(|rec| rec.audit_log_path())
        .expect("live worker opens v5 audit log");
    let worker_tasks = runtime1
        .accounts
        .workers
        .lock()
        .await
        .get(&alice.account_id_hex)
        .expect("worker running")
        .tasks
        .clone();

    let entered = gate.entered.notified();
    let upload_runtime = runtime1.clone();
    let upload_group = group.clone();
    let upload_url_req = upload_url.clone();
    let upload_task = tokio::spawn(async move {
        upload_runtime
            .upload_media(
                "alice",
                &upload_group,
                crate::MediaUploadRequest {
                    attachments: vec![crate::MediaUploadAttachmentRequest {
                        file_name: "upload-root-lease.bin".into(),
                        media_type: "application/octet-stream".into(),
                        plaintext: vec![3; 1024],
                        dim: None,
                        thumbhash: None,
                    }],
                    caption: None,
                    send: true,
                    blossom_server: Some(upload_url_req),
                    message_tags: Vec::new(),
                },
            )
            .await
    });
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, entered)
        .await
        .expect("upload entered PUT gate");

    let mut events = runtime1.subscribe();
    runtime1
        .shared_services()
        .relay_plane()
        .simulate_notification_consumer_exit_for_test();
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        loop {
            match events.recv().await {
                Ok(MarmotAppEvent::AccountError(error))
                    if error.account_id_hex == alice.account_id_hex
                        && error.message.starts_with("runtime receive failed") =>
                {
                    break;
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    panic!("runtime events closed before receive failure");
                }
            }
        }
    })
    .await
    .expect("consumer exit triggers reconnect loop");
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while app1
            .audit_recorder_slot("alice")
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("old audit recorder closed for reconnect");

    gate.release.add_permits(1);
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, async {
        while worker_tasks.in_flight_count() > 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("upload finished during reconnect backoff");

    // Hold the account's recorder slot from another thread so any pre-close
    // flush attempt would wedge; terminal `shutdown_and_close` must stay
    // close-first and release storage and the root lease promptly anyway.
    let recorder_slot = app1.audit_recorder_slot("alice");
    let (slot_locked_tx, slot_locked_rx) = oneshot::channel();
    let (release_slot_tx, release_slot_rx) = std::sync::mpsc::channel::<()>();
    let slot_holder = std::thread::spawn(move || {
        let guard = recorder_slot.lock().unwrap_or_else(|p| p.into_inner());
        assert!(
            guard.is_none(),
            "old audit recorder slot must be empty during reconnect backoff"
        );
        let _ = slot_locked_tx.send(());
        let _ = release_slot_rx.recv();
        drop(guard);
    });
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, slot_locked_rx)
        .await
        .expect("slot holder acquired recorder slot")
        .expect("slot holder signaled lock");

    runtime1.set_shutdown_grace_wait_for_test(Duration::from_millis(50));

    let close_result = tokio::time::timeout(Duration::from_secs(5), runtime1.shutdown_and_close())
        .await
        .expect("shutdown_and_close must not wait on held audit recorder slot");
    assert!(
        close_result.is_ok(),
        "shutdown_and_close must succeed: {close_result:?}"
    );
    assert!(app1.storage_is_closed());
    assert!(
        matches!(
            app1.audit_log_settings(),
            Err(AppError::Storage(
                cgka_traits::storage::StorageError::Closed(_)
            ))
        ),
        "closed app must fail audit_log_settings with StorageError::Closed"
    );

    // While the slot lock is still held, a second exclusive-root runtime
    // acquires the released root cleanly.
    let app2 = MarmotApp::try_with_relays_and_account_home_and_config(
        dir.path(),
        vec![relay_url],
        marmot_account::AccountHome::open(dir.path()),
        config,
    )
    .expect("second runtime acquires released root lease");
    assert!(
        app2.audit_log_settings()
            .expect("second app reads persisted audit settings")
            .enabled
    );
    let runtime2 = MarmotAppRuntime::new(app2.clone());

    // Release the recorder slot so the old worker's late teardown flush runs
    // against closed storage, verify the worker exits cleanly, and confirm no
    // buffered upload row was written after close (before starting "alice" on
    // `app2`).
    let _ = release_slot_tx.send(());
    slot_holder.join().expect("slot holder thread exited");
    timeout(ACCOUNT_OPEN_TEST_DEADLINE, runtime1.shutdown())
        .await
        .expect("old worker exited cleanly after releasing recorder slot");
    let _ = timeout(ACCOUNT_OPEN_TEST_DEADLINE, upload_task).await;
    server.abort();

    let upload_rows: Vec<serde_json::Value> = std::fs::read_to_string(&audit_path)
        .unwrap()
        .lines()
        .map(|line| {
            marmot_forensics::v5::Record::from_json(line.as_bytes()).unwrap();
            serde_json::from_str::<serde_json::Value>(line).unwrap()
        })
        .filter(|v| v["event"]["type"] == "attachment_upload_outcome")
        .collect();
    assert!(
        upload_rows.is_empty(),
        "terminal close-first shutdown must drop buffered reconnect rows instead of writing after close: {upload_rows:#?}"
    );

    runtime2.shutdown_and_close().await.unwrap();
}
