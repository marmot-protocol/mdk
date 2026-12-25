//! Work for one message leaves the account's other, unchanged groups alone
//! (mdk#4833).

use super::*;
use cgka_traits::storage::MessageStorage as _;

/// Counts record reads while messages go out and come in.
#[cfg(feature = "test-policy-overrides")]
mod message_reads {
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        static GROUP_READS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    fn note_group_read(event: rusqlite::trace::TraceEvent<'_>) {
        if let rusqlite::trace::TraceEvent::Stmt(statement, _) = event {
            let sql = statement.sql();
            if sql.starts_with("SELECT") && sql.contains("FROM cgka_groups") {
                let sql = statement.expanded_sql().unwrap_or_default();
                GROUP_READS.with_borrow_mut(|reads| reads.push(sql.to_ascii_lowercase()));
            }
        }
    }

    /// Run `work` and return how many of `groups` had their stored record read.
    async fn groups_read<T>(
        client: &mut AppClient,
        groups: &[GroupId],
        work: impl AsyncFnOnce(&mut AppClient) -> T,
    ) -> usize {
        use rusqlite::trace::TraceEventCodes;
        let storages = [
            client.engine_storage.clone(),
            client.app.account_storage(&client.state.label).unwrap(),
        ];
        let trace = |codes, hook: Option<fn(rusqlite::trace::TraceEvent<'_>)>| {
            for storage in &storages {
                storage.trace_queries_for_test(codes, hook).unwrap();
            }
        };
        GROUP_READS.take();
        trace(TraceEventCodes::SQLITE_TRACE_STMT, Some(note_group_read));
        work(client).await;
        trace(TraceEventCodes::empty(), None);
        let reads = GROUP_READS.take();
        groups
            .iter()
            .filter(|group| {
                let id = hex::encode(group.as_slice());
                // A read that names no group reads them all.
                reads
                    .iter()
                    .any(|sql| sql.contains(&id) || !sql.contains("where"))
            })
            .count()
    }

    /// The groups read are counted on the test's own thread, so this one runs on
    /// a current-thread runtime.
    #[tokio::test]
    async fn a_message_reads_no_record_of_an_unchanged_group() {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        home.create_account("alice").unwrap();
        let bob = home.create_account("bob").unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let app = MarmotApp::with_relay_and_config(
            dir.path(),
            "wss://relay.example",
            MarmotAppConfig::white_noise()
                .with_allow_loopback_relay_endpoints(true)
                .with_open_ranking_provider(None, Vec::new())
                .with_dev_settlement_quiescence_ms(0),
        )
        .with_test_relay_client(relay.clone());
        remember_test_member_inbox(&app, &bob.account_id_hex, "wss://relay.example");
        let plane = MarmotRelayPlane::new(None, relay.clone());
        let (mut alice, mut bob) = clients_for_invite(&app, &plane).await;
        let shared = create_test_group(&mut alice, "shared", &[bob_id(&bob).as_str()]).await;
        assert_eq!(
            bob.sync().await.unwrap().joined_groups,
            std::slice::from_ref(&shared)
        );
        let mut others = Vec::new();
        for index in 0..19 {
            others.push(create_test_group(&mut bob, &format!("other {index}"), &[]).await);
        }
        assert!(bob.state.groups.iter().all(|g| g.encrypted_media.required));

        let mut read_while_sending = Vec::new();
        for text in ["first", "second"] {
            let shared = shared.clone();
            read_while_sending.push(
                groups_read(&mut bob, &others, async |bob| {
                    bob.send_app_event(&shared, chat(text)).await.unwrap()
                })
                .await,
            );
        }
        let mut cursor = relay.published_events.lock().unwrap().len();
        let mut read_while_receiving = Vec::new();
        for text in ["third", "fourth"] {
            alice.send_app_event(&shared, chat(text)).await.unwrap();
            read_while_receiving.push(
                groups_read(&mut bob, &others, async |bob| {
                    pq_welcome::deliver_new_events(bob, &relay, &mut cursor).await
                })
                .await,
            );
        }
        assert_eq!(app.messages("bob").unwrap().len(), 4);
        assert_eq!(
            (read_while_sending[1], read_while_receiving[1]),
            (0, 0),
            "first and second send {read_while_sending:?}, delivery {read_while_receiving:?}"
        );

        // A commit ends its own group's reuse, and no other's.
        assert_eq!(
            groups_read(&mut bob, &others, async |bob| {
                bob.update_group_profile(&others[0], Some("renamed"), None)
                    .await
                    .unwrap();
                bob.send_app_event(&shared, chat("fifth")).await.unwrap()
            })
            .await,
            1
        );
    }

    fn bob_id(client: &AppClient) -> String {
        client
            .app
            .account_home()
            .account(&client.state.label)
            .unwrap()
            .account_id_hex
    }

    fn chat(content: &str) -> AppMessageIntent {
        AppMessageIntent::Chat {
            content: content.to_owned(),
        }
    }
}

fn warm(client: &mut AppClient) -> crate::client::EncryptedMediaWarmStats {
    client.cache_current_encrypted_media_epoch_secrets()
}

fn warmed() -> crate::client::EncryptedMediaWarmStats {
    crate::client::EncryptedMediaWarmStats {
        groups_considered: 1,
        warmed: 1,
        ..Default::default()
    }
}

fn settled() -> crate::client::EncryptedMediaWarmStats {
    crate::client::EncryptedMediaWarmStats {
        groups_considered: 1,
        skipped_settled: 1,
        ..Default::default()
    }
}

fn media_secret(client: &AppClient, group_id: &GroupId, epoch: u64) -> Option<Vec<u8>> {
    client
        .app
        .account_storage(&client.state.label)
        .unwrap()
        .app_storage()
        .encrypted_media_epoch_secret(
            &hex::encode(group_id.as_slice()),
            GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
            epoch,
        )
        .unwrap()
}

fn routed(client: &AppClient, group_id: &GroupId) -> bool {
    let routing = client.routing.snapshot();
    routing.group_routes.iter().any(|r| &r.group_id == group_id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_commit_a_removal_and_a_restored_snapshot_each_end_the_reuse() {
    let dir = tempfile::tempdir().unwrap();
    let (_, _relay, _app, mut client) =
        scripted_client(&dir, "alice", &["wss://relay.example"]).await;
    let group_id = create_test_group(&mut client, "changes", &[]).await;
    warm(&mut client);
    assert_eq!(warm(&mut client), settled());

    client
        .update_group_profile(&group_id, Some("renamed"), None)
        .await
        .unwrap();
    warm(&mut client);
    let record = client.runtime.group_record(&group_id).unwrap();
    assert!(media_secret(&client, &group_id, record.epoch.0).is_some());
    assert_eq!(warm(&mut client), settled());
    assert!(routed(&client, &group_id));

    let storage = client.engine_storage.clone();
    storage.create_group_snapshot(&group_id, "live").unwrap();
    let mut removed = record;
    removed.removed = true;
    storage.put_group(&removed).unwrap();
    assert!(client.refresh_group_routes().unwrap().routing_changed);
    assert!(!routed(&client, &group_id));
    assert_eq!(warm(&mut client).skipped_terminal, 1);

    storage
        .rollback_group_to_snapshot(&group_id, "live")
        .unwrap();
    assert!(client.refresh_group_routes().unwrap().routing_changed);
    assert!(routed(&client, &group_id));
    assert_eq!(warm(&mut client), warmed());
}

/// The TEMP tables shadow the real ones, so each read fails and later works
/// again with no write to end a wrongly kept answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_read_is_tried_again() {
    let dir = tempfile::tempdir().unwrap();
    let (_, _relay, app, mut client) =
        scripted_client(&dir, "alice", &["wss://relay.example"]).await;
    create_test_group(&mut client, "failing", &[]).await;
    for (storage, table) in [
        (client.engine_storage.clone(), "cgka_groups"),
        (
            app.account_storage("alice").unwrap(),
            "encrypted_media_epoch_secrets",
        ),
    ] {
        client.group_facts = Default::default();
        storage
            .execute_batch_for_test(&format!("CREATE TEMP TABLE {table} (unread)"))
            .unwrap();
        for _ in 0..2 {
            assert_eq!(warm(&mut client).failures, 1, "{table}");
        }
        storage
            .execute_batch_for_test(&format!("DROP TABLE temp.{table}"))
            .unwrap();
        assert_eq!(warm(&mut client), warmed(), "{table}");
        assert_eq!(warm(&mut client), settled(), "{table}");
    }
}

/// Storage refuses a retired epoch's secret, so the pass settles without it;
/// a message that refers to that epoch lets the secret be stored once more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retired_epoch_settles_until_a_message_refers_to_it() {
    let dir = tempfile::tempdir().unwrap();
    let (_, _relay, app, mut client) =
        scripted_client(&dir, "alice", &["wss://relay.example"]).await;
    let group_id = create_test_group(&mut client, "retired", &[]).await;
    let group_id_hex = hex::encode(group_id.as_slice());
    let pin = client.runtime.epoch_pin(&group_id).unwrap();
    app.account_storage("alice")
        .unwrap()
        .execute_batch_for_test(&format!(
            "DELETE FROM encrypted_media_epoch_secrets;
             INSERT INTO encrypted_media_epoch_secret_retirement_watermarks (
                 group_id_hex, retired_through_epoch, retired_at_unix_seconds
             ) VALUES ('{group_id_hex}', {}, 1);",
            pin.epoch.0
        ))
        .unwrap();
    client.group_facts = Default::default();
    assert_eq!(warm(&mut client), warmed());
    assert_eq!(warm(&mut client), settled());
    assert_eq!(media_secret(&client, &group_id, pin.epoch.0), None);

    client
        .send_app_event(
            &group_id,
            AppMessageIntent::Media {
                message_tags: Vec::new(),
                attachments: vec![MediaAttachmentReference {
                    locators: vec![MediaLocator {
                        kind: "blossom-v1".to_owned(),
                        value: format!("https://media.example/{}.bin", "55".repeat(32)),
                    }],
                    ciphertext_sha256: "55".repeat(32),
                    plaintext_sha256: "13".repeat(32),
                    nonce_hex: "24".repeat(12),
                    file_name: "c.png".to_owned(),
                    media_type: "image/png".to_owned(),
                    version: "encrypted-media-v2".to_owned(),
                    source_epoch: pin.epoch.0,
                    source_epoch_identity: Some(hex::encode(pin.identity)),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
            },
        )
        .await
        .unwrap();
    warm(&mut client);
    assert!(media_secret(&client, &group_id, pin.epoch.0).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_group_loaded_late_is_warmed_once_it_loads() {
    let dir = tempfile::tempdir().unwrap();
    let (_, relay, app, mut client) =
        scripted_client(&dir, "alice", &["wss://relay.example"]).await;
    let group_id = create_test_group(&mut client, "late", &[]).await;
    drop(client);
    let plane = MarmotRelayPlane::new(None, relay);
    let mut client = app
        .local_client_with_relay_plane_and_hydration("alice", &plane, None, true, None)
        .await
        .unwrap();
    client.refresh_group_routes().unwrap();
    let before = warm(&mut client);
    assert_eq!((before.warmed, before.skipped_settled), (0, 0));

    client.runtime.ensure_group_hydrated(&group_id).unwrap();
    client.refresh_group_routes().unwrap();
    assert!(routed(&client, &group_id));
    assert_eq!(warm(&mut client), warmed());
    assert_eq!(warm(&mut client), settled());
}
