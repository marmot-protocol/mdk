//! Manual backup reader composition. Archive crypto has its own unit owners;
//! these tests own actual membership, HTTP, persistence and worker lifecycle.

use super::super::history_delivery::add_laptop;
use super::*;
use crate::history_bundle::ReInitLink;
use crate::{BackupRestorePhase, BackupRestoreWords, HistoryImportProvenance};
use cgka_traits::storage::GroupStorage as _;
use std::collections::HashMap;

async fn restore(client: &mut AppClient, words: &Words) -> crate::BackupRestoreStatus {
    client
        .begin_backup_restore(BackupRestoreWords::new(words.phrase.clone()))
        .unwrap();
    while let Some(work) = client.prepare_backup_restore().unwrap() {
        client.finish_backup_restore(work.run().await);
    }
    client.backup_restore_status()
}

/// The first relay completes empty while the pointer-holding relay does
/// not finish. Positive views expose real signed publications from that
/// relay's retained prefix; this fixture supplies no restore/import result.
pub(super) struct PartialPointerView {
    pub(super) relay: Arc<ScriptedPushRelayClient>,
    pub(super) visible: bool,
    pub(super) any_completed: bool,
}

#[async_trait]
impl transport_nostr::DirectoryRelayFetcher for PartialPointerView {
    async fn fetch_directory_events(
        &self,
        request: transport_nostr::DirectoryFetchRequest,
    ) -> Result<Vec<transport_nostr::DirectoryRelayEventRecord>, String> {
        let mut records = self.relay.fetch_directory_events(request).await?;
        if !self.visible
            || !records.iter().any(|record| {
                record
                    .endpoints
                    .iter()
                    .any(|endpoint| endpoint.0 == "wss://unfinished-pointer.example")
            })
        {
            records.clear();
        }
        Ok(records)
    }

    async fn fetch_directory_events_with_completion(
        &self,
        request: transport_nostr::DirectoryFetchRequest,
    ) -> Result<transport_nostr::DirectoryFetchOutcome, String> {
        let complete_endpoints: Vec<_> = request
            .endpoints
            .iter()
            .filter(|endpoint| self.any_completed && endpoint.0 == "wss://completed-empty.example")
            .cloned()
            .collect();
        let complete =
            !request.endpoints.is_empty() && complete_endpoints.len() == request.endpoints.len();
        let records = self.fetch_directory_events(request).await?;
        Ok(transport_nostr::DirectoryFetchOutcome {
            records,
            complete,
            complete_endpoints,
        })
    }
}

async fn write_backup(client: &mut AppClient) {
    let pass = client
        .prepare_backup_pass()
        .unwrap()
        .expect("a due writer pass");
    client.finish_backup_pass(pass.run().await).await;
}

fn first_message(client: &AppClient, chat: &GroupId) -> String {
    client
        .export_chat_history(chat, None, HISTORY_BUNDLE_MAX_PLAINTEXT)
        .unwrap()
        .unwrap()
        .bundle
        .events[0]
        .event
        .id
        .clone()
}

/// Incomplete discovery never proves absence, including a positive empty
/// pointer that may have been superseded on the unfinished relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn incomplete_backup_pointer_views_preserve_the_private_catalog_and_report_partial() {
    let blossom = local_blossom();
    let (mut devices, chat, words) = lone_writer(&blossom).await;
    write_backup(&mut devices.phone).await;
    add_laptop(&mut devices, &chat).await;
    assert_eq!(
        restore(&mut devices.laptop, &words).await.phase,
        BackupRestorePhase::Complete
    );
    assert_eq!(
        devices.laptop.backup_history_availability(&chat).unwrap()[0].backups,
        1
    );
    let account = devices.laptop.app.account_home().account("alice").unwrap();
    let directory = devices.laptop.app.directory();
    let mut entry = directory
        .directory_entry_for_account_id(&account.account_id_hex)
        .unwrap()
        .unwrap_or_else(|| directory.empty_directory_record_for_test(&account.account_id_hex));
    entry.relay_lists.nip65.created_at = unix_now_seconds();
    entry.relay_lists.nip65.relays = vec![
        "wss://completed-empty.example".into(),
        "wss://unfinished-pointer.example".into(),
    ];
    entry.relay_lists.refresh();
    directory.save_directory_entry_for_test(&entry).unwrap();
    let complete_plane = devices.laptop.app.inner.relay_plane.clone();
    for (visible, any_completed, expected) in [
        (false, true, BackupRestorePhase::Unavailable),
        (true, true, BackupRestorePhase::Partial),
        (true, false, BackupRestorePhase::Partial),
    ] {
        devices.laptop.app.inner_mut().relay_plane =
            MarmotRelayPlane::new_with_directory_fetcher_for_test(
                None,
                devices.relay.clone(),
                Arc::new(PartialPointerView {
                    relay: devices.relay.clone(),
                    visible,
                    any_completed,
                }),
                false,
            );
        let status = restore(&mut devices.laptop, &words).await;
        assert_eq!(status.phase, expected);
        assert_eq!(
            devices.laptop.backup_history_availability(&chat).unwrap()[0].backups,
            1,
            "an unfinished view cannot prune the earlier complete catalog"
        );
        assert!(
            devices.laptop.prepare_backup_restore().unwrap().is_none(),
            "terminal partial/unavailable results release the secret-backed job"
        );
    }
    let at = pointer_event(&devices.relay, &words.public)
        .unwrap()
        .created_at
        + 1;
    publish_pointer_at(
        &devices.phone,
        &devices.relay,
        &words.public,
        Vec::new(),
        at,
    )
    .await;
    assert_eq!(
        restore(&mut devices.laptop, &words).await.phase,
        BackupRestorePhase::Partial
    );
    assert_eq!(
        devices.laptop.backup_history_availability(&chat).unwrap()[0].backups,
        1,
        "a valid but incomplete empty pointer is not authoritative absence"
    );
    devices.laptop.app.inner_mut().relay_plane = complete_plane;
    assert_eq!(
        restore(&mut devices.laptop, &words).await.phase,
        BackupRestorePhase::Complete
    );
    assert!(
        devices
            .laptop
            .backup_history_availability(&chat)
            .unwrap()
            .is_empty(),
        "a completed signed empty pointer can prune its own key's catalog"
    );
}

/// A real writer's archive fills only the reader's current chat. Unknown
/// chats stay metadata; preferences and another current recovery key stay
/// untouched. A later real join after reopen gets a words-again hint.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backup_restore_imports_only_current_memberships_and_catalog_survives_a_later_join() {
    let blossom = local_blossom();
    let (mut devices, chat, words) = lone_writer(&blossom).await;
    let first = first_message(&devices.phone, &chat);
    let unknown = devices
        .phone
        .create_group("not joined yet", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let unknown_message = send_text(&mut devices.phone, &unknown, "history for later").await;
    devices
        .phone_app
        .set_chat_pinned("alice", &hex::encode(chat.as_slice()), true)
        .unwrap();
    // A standalone writer may retain small state from an earlier link.
    // Record real local settings through the storage sync owner; the app's
    // live DG broadcaster correctly does nothing without a device group.
    let writer_state = storage(&devices.phone_app);
    writer_state.start_small_state().unwrap();
    let account = devices.phone_app.account_home().account("alice").unwrap();
    writer_state
        .sync_small_state(
            &account.account_id_hex,
            &[],
            &crate::small_state::SmallStateMergeRule,
            &MarmotApp::chat_list_mention_classifier(&account.account_id_hex),
        )
        .unwrap();
    assert!(!writer_state.small_state_items().unwrap().is_empty());
    write_backup(&mut devices.phone).await;
    let entries = pointer(&devices.relay, &words.public);
    assert_eq!(entries.len(), 1);
    let (_, index) = read_backup(&blossom, &entries[0], &words.public);
    let skipped = index
        .chats
        .iter()
        .find(|entry| entry.chat == hex::encode(unknown.as_slice()))
        .unwrap()
        .blobs[0]
        .sha256
        .clone();
    let small = index
        .small_state
        .as_ref()
        .expect("the writer includes small state")
        .sha256
        .clone();
    add_laptop(&mut devices, &chat).await;
    assert!(devices.laptop.runtime.own_leaf_index(&chat).is_ok());
    let current_words = confirm_words(&mut devices.laptop).await;
    assert_ne!(current_words.public, words.public);
    let reader = storage(&devices.laptop_app);
    assert!(
        reader
            .timeline_message(&hex::encode(chat.as_slice()), &first)
            .unwrap()
            .is_none()
    );
    let before_state = reader.small_state_items().unwrap();
    let before_key = reader.kept_recovery_key().unwrap();
    let before_pin = devices.laptop.runtime.epoch_pin(&chat).unwrap();
    let unrelated = devices
        .laptop
        .create_group("not in the archive", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let published = devices.relay.published_event_ids();
    drop(devices.laptop);
    let plane = MarmotRelayPlane::new(None, devices.relay.clone());
    devices.laptop = devices
        .laptop_app
        .local_client_with_relay_plane_and_hydration("alice", &plane, None, true, None)
        .await
        .unwrap();
    assert!(
        devices
            .laptop
            .runtime
            .unhydrated_group_ids()
            .contains(&chat)
    );
    assert!(
        devices
            .laptop
            .runtime
            .unhydrated_group_ids()
            .contains(&unrelated)
    );
    let status = restore(&mut devices.laptop, &words).await;
    assert!(
        !devices
            .laptop
            .runtime
            .unhydrated_group_ids()
            .contains(&chat)
    );
    assert!(
        devices
            .laptop
            .runtime
            .unhydrated_group_ids()
            .contains(&unrelated),
        "restore hydrates indexed current candidates, not an account-wide barrier"
    );
    assert_eq!(status.phase, BackupRestorePhase::Complete);
    assert_eq!(status.imported_events, 1);
    let added = reader
        .timeline_message(&hex::encode(chat.as_slice()), &first)
        .unwrap()
        .unwrap();
    assert_eq!(added.plaintext, "before the backup");
    assert_eq!(added.source_message_id_hex, None);
    assert!(matches!(
        reader
            .app_event_import_provenance(&hex::encode(chat.as_slice()), &first)
            .unwrap(),
        Some(HistoryImportProvenance::Backup(_))
    ));
    assert_eq!(reader.small_state_items().unwrap(), before_state);
    assert_eq!(reader.kept_recovery_key().unwrap(), before_key);
    assert_eq!(devices.laptop.runtime.epoch_pin(&chat).unwrap(), before_pin);
    assert_eq!(
        devices.relay.published_event_ids(),
        published,
        "restore publishes nothing"
    );
    assert!(matches!(
        devices
            .laptop_app
            .account_storage("alice")
            .unwrap()
            .get_group(&unknown),
        Err(cgka_traits::storage::StorageError::NotFound)
    ));
    assert!(devices.laptop.state_group_record(&unknown).is_none());
    assert!(
        devices
            .laptop
            .backup_history_availability(&unknown)
            .unwrap()
            .is_empty()
    );
    assert!(!blossom.reads.lock().unwrap().contains(&skipped));
    assert!(!blossom.reads.lock().unwrap().contains(&small));
    assert!(blossom.deleters.lock().unwrap().is_empty());

    // Reopen fresh database connections, not only the AppClient: catalog
    // and provenance survive, while no restore secret/job resumes at open.
    drop(devices.laptop);
    devices.laptop_app.close_storage().unwrap();
    let reopened = device_group_app_at(&devices._dirs[1], devices.relay.clone());
    let plane = MarmotRelayPlane::new(None, devices.relay.clone());
    devices.laptop = reopened
        .local_client_with_relay_plane_and_hydration("alice", &plane, None, true, None)
        .await
        .unwrap();
    devices.laptop_app = reopened;
    assert!(
        devices
            .laptop
            .runtime
            .unhydrated_group_ids()
            .contains(&chat)
    );
    assert_eq!(
        devices
            .laptop
            .backup_history_availability(&chat)
            .unwrap()
            .len(),
        1,
        "a current cold chat still exposes its persisted private availability hint"
    );
    assert!(
        devices
            .laptop
            .runtime
            .unhydrated_group_ids()
            .contains(&unrelated)
    );
    let reader = storage(&devices.laptop_app);
    assert_eq!(
        devices.laptop.backup_restore_status().phase,
        BackupRestorePhase::Idle
    );
    assert!(devices.laptop.prepare_backup_restore().unwrap().is_none());
    let mut changes = devices.laptop.watch_backup_restore();
    let revision = changes.snapshot().revision;
    add_laptop(&mut devices, &unknown).await;
    devices.laptop.publish_backup_restore_availability();
    assert!(changes.changed().await.unwrap().revision > revision);
    let availability = devices
        .laptop
        .backup_history_availability(&unknown)
        .unwrap();
    assert_eq!(availability.len(), 1);
    assert_eq!(availability[0].recovery_public_key.as_slice(), words.public);
    assert!(
        reader
            .timeline_message(&hex::encode(unknown.as_slice()), &unknown_message)
            .unwrap()
            .is_none()
    );
    let repeated = restore(&mut devices.laptop, &words).await;
    assert_eq!(repeated.phase, BackupRestorePhase::Complete);
    assert_eq!(
        repeated.imported_events, 1,
        "only the later joined chat was missing"
    );
    assert_eq!(
        reader
            .timeline_message(&hex::encode(unknown.as_slice()), &unknown_message)
            .unwrap()
            .unwrap()
            .plaintext,
        "history for later"
    );
}

async fn remove_reader_leaf(devices: &mut Devices, chat: &GroupId) {
    let key = crate::tests::own_signature_key_in(&devices.laptop, chat);
    let effects = devices
        .phone
        .runtime
        .send(SendIntent::RemoveOwnAccountDevices {
            group_id: chat.clone(),
            leaf_signature_keys: vec![key],
        })
        .await
        .unwrap();
    devices
        .phone
        .observe_drained_session_events(&effects)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            deliver_all(&mut devices.laptop, &devices.relay).await;
            devices.laptop.sync().await.unwrap();
            for group in devices.laptop.take_pending_convergence_groups() {
                devices
                    .laptop
                    .advance_convergence_with_projection_progress_and_yield(
                        &group,
                        None,
                        std::future::pending(),
                    )
                    .await
                    .unwrap();
            }
            if devices.laptop.runtime.group_record(chat).unwrap().removed {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the actual removal becomes canonical on its receiver");
    let record = devices.laptop.runtime.group_record(chat).unwrap();
    assert!(record.removed);
    assert!(
        !record.members.is_empty(),
        "the account still has its other device"
    );
}

/// A selected archive is not permission: a real peer removes this exact
/// device while another account-device remains, both before HTTP admission
/// and while a different blob is held at the server. Neither row is restored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn losing_own_leaf_before_fetch_or_before_apply_prevents_backup_history() {
    let blossom = local_blossom();
    let (mut devices, one, words) = lone_writer(&blossom).await;
    let two = devices
        .phone
        .create_group("second current chat", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    send_text(&mut devices.phone, &two, "old second message").await;
    let messages = HashMap::from([
        (one.clone(), first_message(&devices.phone, &one)),
        (two.clone(), first_message(&devices.phone, &two)),
    ]);
    write_backup(&mut devices.phone).await;
    let entries = pointer(&devices.relay, &words.public);
    let (_, index) = read_backup(&blossom, &entries[0], &words.public);
    let ordered = index
        .blobs()
        .map(|(_, chat, blob)| {
            (
                GroupId::new(hex::decode(&chat.chat).unwrap()),
                blob.sha256.clone(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(ordered.len(), 2);
    add_laptop(&mut devices, &one).await;
    add_laptop(&mut devices, &two).await;
    devices
        .laptop
        .begin_backup_restore(BackupRestoreWords::new(words.phrase.clone()))
        .unwrap();
    // The catalog becomes visible only after a real head has been read and
    // accepted, before the serialized worker admits its next content fetch.
    while devices
        .laptop
        .backup_history_availability(&one)
        .unwrap()
        .is_empty()
    {
        let work = devices.laptop.prepare_backup_restore().unwrap().unwrap();
        devices.laptop.finish_backup_restore(work.run().await);
    }
    assert!(!blossom.reads.lock().unwrap().contains(&ordered[0].1));
    remove_reader_leaf(&mut devices, &ordered[0].0).await;
    let mut hold = blossom.hold_get(&ordered[1].1);
    let work = devices
        .laptop
        .prepare_backup_restore()
        .unwrap()
        .expect("the other current chat still progresses");
    let mut task = tokio::spawn(work.run());
    tokio::time::timeout(Duration::from_secs(30),async {
        tokio::select! {
            _=hold.entered()=>{},
            result=&mut task=> {
                drop(result.unwrap());
                assert!(!blossom.reads.lock().unwrap().contains(&ordered[0].1),"must not fetch a chat after this device lost its leaf");
                panic!("the still-current chat should be waiting at its actual GET");
            }
        }
    }).await.expect("the actual second GET enters its barrier");
    assert!(!blossom.reads.lock().unwrap().contains(&ordered[0].1));
    remove_reader_leaf(&mut devices, &ordered[1].0).await;
    hold.release();
    devices.laptop.finish_backup_restore(task.await.unwrap());
    let status = devices.laptop.backup_restore_status();
    assert_eq!(status.phase, BackupRestorePhase::Partial);
    assert_eq!(
        status.imported_events, 0,
        "a device with no current leaf imports no history"
    );
    assert_eq!(status.skipped_bundles, 2);
    // Finishing the final result releases its secrets immediately; another
    // media credit/prepare call is not needed to complete the operation.
    assert!(devices.laptop.prepare_backup_restore().unwrap().is_none());
    let reader = storage(&devices.laptop_app);
    for (chat, id) in messages {
        assert!(
            reader
                .timeline_message(&hex::encode(chat.as_slice()), &id)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            reader
                .app_event_import_provenance(&hex::encode(chat.as_slice()), &id)
                .unwrap(),
            None
        );
    }
}

/// Manual restore is worker-owned, not an HTTP future's database lease.
/// Cancelling keeps its committed prefix; shutting down during a later
/// explicit retry releases the root and never resumes secrets on reopen.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manual_backup_restore_cancels_and_closes_while_a_blob_is_held() {
    let blossom = local_blossom();
    let (mut devices, one, words) = lone_writer(&blossom).await;
    let two = devices
        .phone
        .create_group("second chat", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    send_text(&mut devices.phone, &two, "second history").await;
    write_backup(&mut devices.phone).await;
    let entries = pointer(&devices.relay, &words.public);
    let (_, index) = read_backup(&blossom, &entries[0], &words.public);
    let ordered = index
        .blobs()
        .map(|(_, chat, blob)| {
            (
                GroupId::new(hex::decode(&chat.chat).unwrap()),
                blob.sha256.clone(),
            )
        })
        .collect::<Vec<_>>();
    let ids = HashMap::from([
        (one.clone(), first_message(&devices.phone, &one)),
        (two.clone(), first_message(&devices.phone, &two)),
    ]);
    add_laptop(&mut devices, &one).await;
    add_laptop(&mut devices, &two).await;
    // A known cancellation wins before a prepared content future starts
    // I/O. This observes the actual GET log, not a deadline or task counter.
    let cancelled = devices
        .laptop
        .begin_backup_restore(BackupRestoreWords::new(words.phrase.clone()))
        .unwrap()
        .operation
        .unwrap();
    while devices
        .laptop
        .backup_history_availability(&one)
        .unwrap()
        .is_empty()
    {
        let work = devices.laptop.prepare_backup_restore().unwrap().unwrap();
        devices.laptop.finish_backup_restore(work.run().await);
    }
    let cancelled_work = devices.laptop.prepare_backup_restore().unwrap().unwrap();
    let reads_before_cancelled_work = blossom.reads.lock().unwrap().len();
    assert!(devices.laptop.cancel_backup_restore(cancelled));
    devices
        .laptop
        .finish_backup_restore(cancelled_work.run().await);
    assert_eq!(
        blossom.reads.lock().unwrap().len(),
        reads_before_cancelled_work,
        "a prepared content work starts no GET after its operation was cancelled"
    );
    assert_eq!(
        devices.laptop.backup_restore_status().phase,
        BackupRestorePhase::Cancelled
    );
    let before_worker = storage(&devices.laptop_app);
    for (chat, id) in &ids {
        assert!(
            before_worker
                .timeline_message(&hex::encode(chat.as_slice()), id)
                .unwrap()
                .is_none(),
            "cancelled prepared content imports nothing"
        );
    }
    // Ordinary encrypted-media downloads share the worker's HTTP credits.
    let media_chat = devices
        .laptop
        .create_group("media capacity", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let uploaded = devices
        .laptop
        .upload_media(
            &media_chat,
            MediaUploadRequest {
                attachments: vec![MediaUploadAttachmentRequest {
                    file_name: "ordinary.txt".into(),
                    media_type: "text/plain".into(),
                    plaintext: b"ordinary transfer".to_vec(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                // Sent, so a stored message vouches for its author (mdk#4230).
                send: true,
                blossom_server: Some(blossom.url.clone()),
                message_tags: Vec::new(),
            },
        )
        .await
        .unwrap();
    let media_reference = uploaded.attachments[0].reference.clone();
    let media_message = uploaded.sent.expect("sent").message_ids[0].clone();
    let Devices {
        _dirs,
        relay,
        laptop_app,
        laptop,
        ..
    } = devices;
    drop(laptop);
    let root = laptop_app.account_home().root().to_path_buf();
    let reader = storage(&laptop_app);
    let runtime = MarmotAppRuntime::new(laptop_app.clone());
    runtime.reconcile_accounts().await.unwrap();
    let mut watch = runtime.watch_backup_restore("alice").await.unwrap();
    let mut media_holds = Vec::new();
    let mut downloads = Vec::new();
    // Every media slot but the one background admission keeps free.
    let ordinary = crate::runtime::account_worker::MEDIA_HTTP_IN_FLIGHT_LIMIT - 1;
    for _ in 0..ordinary {
        let mut held = blossom.hold_get(&media_reference.ciphertext_sha256);
        let download_runtime = runtime.clone();
        let group = media_chat.clone();
        let reference = media_reference.clone();
        let message = media_message.clone();
        downloads.push(tokio::spawn(async move {
            download_runtime
                .download_media("alice", &group, Some(&message), reference)
                .await
        }));
        tokio::time::timeout(Duration::from_secs(5), held.entered())
            .await
            .unwrap();
        media_holds.push(held);
    }
    let mut hold = blossom.hold_get(&ordered[1].1);
    let first = runtime
        .begin_backup_restore("alice", BackupRestoreWords::new(words.phrase.clone()))
        .await
        .unwrap()
        .operation
        .unwrap();
    assert_eq!(
        runtime.backup_restore_status("alice").await.unwrap().phase,
        BackupRestorePhase::Discovering,
        "ordinary transfers in every unreserved slot hold back the background lane"
    );
    media_holds.remove(0).release();
    assert_eq!(
        downloads.remove(0).await.unwrap().unwrap().plaintext,
        b"ordinary transfer"
    );
    tokio::time::timeout(Duration::from_secs(5), hold.entered())
        .await
        .expect("returning ordinary media capacity resumes restore without a maintenance tick");
    for held in media_holds {
        held.release();
    }
    for download in downloads {
        assert_eq!(
            download.await.unwrap().unwrap().plaintext,
            b"ordinary transfer"
        );
    }
    assert!(
        reader
            .timeline_message(&hex::encode(ordered[0].0.as_slice()), &ids[&ordered[0].0])
            .unwrap()
            .is_some()
    );
    assert!(
        reader
            .timeline_message(&hex::encode(ordered[1].0.as_slice()), &ids[&ordered[1].0])
            .unwrap()
            .is_none()
    );
    assert_eq!(
        runtime
            .backup_restore_status("alice")
            .await
            .unwrap()
            .imported_events,
        1
    );
    assert!(runtime.cancel_backup_restore("alice", first).await.unwrap());
    tokio::time::timeout(Duration::from_secs(5), async {
        while watch.changed().await.unwrap().phase != BackupRestorePhase::Cancelled {}
    })
    .await
    .expect("cancellation publishes without waiting for HTTP");
    // Keep the cancelled response held: the next explicit operation must
    // progress without waiting for its predecessor's HTTP response.
    // A stale UI action must not cancel this next explicit words-again job.
    let mut held_retry = blossom.hold_get(&ordered[1].1);
    let second = runtime
        .begin_backup_restore("alice", BackupRestoreWords::new(words.phrase.clone()))
        .await
        .unwrap()
        .operation
        .unwrap();
    assert_ne!(first, second);
    assert!(!runtime.cancel_backup_restore("alice", first).await.unwrap());
    tokio::time::timeout(Duration::from_secs(30), held_retry.entered())
        .await
        .unwrap();
    hold.release();
    assert_eq!(
        runtime
            .backup_restore_status("alice")
            .await
            .unwrap()
            .imported_events,
        0,
        "the committed prefix is not imported twice"
    );
    tokio::time::timeout(Duration::from_secs(10), runtime.shutdown_and_close())
        .await
        .expect("a held HTTP read must not retain the account/root lease")
        .unwrap();
    assert!(laptop_app.storage_is_closed());
    drop(
        crate::MarmotRootRuntimeLease::try_acquire(&root)
            .expect("the root lease is released while HTTP is still held"),
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        while watch.changed().await.is_ok() {}
    })
    .await
    .expect("a surviving watch owns neither the worker nor its secrets");
    held_retry.release();
    let reopened = device_group_app_at(&_dirs[1], relay);
    let reopened_storage = storage(&reopened);
    assert!(
        reopened_storage
            .timeline_message(&hex::encode(ordered[0].0.as_slice()), &ids[&ordered[0].0])
            .unwrap()
            .is_some()
    );
    assert!(
        reopened_storage
            .timeline_message(&hex::encode(ordered[1].0.as_slice()), &ids[&ordered[1].0])
            .unwrap()
            .is_none()
    );
    let reopened_runtime = MarmotAppRuntime::new(reopened);
    reopened_runtime.reconcile_accounts().await.unwrap();
    assert_eq!(
        reopened_runtime
            .backup_restore_status("alice")
            .await
            .unwrap()
            .phase,
        BackupRestorePhase::Idle
    );
    reopened_runtime.shutdown_and_close().await.unwrap();
}

/// Every listed archive matters: the writer may have since forgotten a
/// chat that this reader still holds. A missing older blob leaves a partial
/// result with its newer committed prefix; only a manual retry fills it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_partial_backup_restore_keeps_its_prefix_and_retries_older_unique_history_manually() {
    let blossom = local_blossom();
    let (mut devices, older_chat, words) = lone_writer(&blossom).await;
    let older_event = first_message(&devices.phone, &older_chat);
    write_backup(&mut devices.phone).await;
    let original = pointer(&devices.relay, &words.public).remove(0);
    let (head, mut old_index) = read_backup(&blossom, &original, &words.public);
    let older_blob = old_index.chats[0].blobs[0].sha256.clone();
    // Date the complete archive consistently to exercise the writer's daily
    // rule without a clock seam. A fresh id gives the resealed index a fresh
    // derived key; no fixed AEAD key/nonce pair is reused for changed bytes.
    old_index.written_at -= 2 * DAY;
    let key_bytes = zeroize::Zeroizing::new(opened_archive_key(&head, &words));
    let key = ArchiveKey::from_opened(head.version, &key_bytes).unwrap();
    let older_id = crate::backup_archive::new_backup_id();
    let old_head = BackupHead::seal(older_id, &key, &words.public, &old_index)
        .unwrap()
        .encode();
    let old_hash = hex::encode(Sha256::digest(&old_head));
    let old_entry = PointerEntry::new(
        &older_id,
        old_index.written_at,
        crate::backup_archive::BlobLocator {
            sha256: old_hash.clone(),
            size: old_head.len() as u64,
            server: blossom.url.clone(),
        },
    );
    blossom.blobs.lock().unwrap().insert(old_hash, old_head);
    publish_pointer(
        &devices.phone,
        &devices.relay,
        &words.public,
        vec![old_entry.clone()],
    )
    .await;
    add_laptop(&mut devices, &older_chat).await;
    assert!(devices.phone.forget_group_local(&older_chat).await.unwrap());
    let newer_chat = devices
        .phone
        .create_group("newer chat", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let newer_event = send_text(&mut devices.phone, &newer_chat, "newer available history").await;
    due_now(&devices.phone);
    write_backup(&mut devices.phone).await;
    let listed = pointer(&devices.relay, &words.public);
    assert_eq!(listed.len(), 2);
    let (_, newer_index) = read_backup(&blossom, &listed[0], &words.public);
    assert_eq!(newer_index.chats.len(), 1);
    assert_eq!(
        newer_index.chats[0].chat,
        hex::encode(newer_chat.as_slice())
    );
    assert_eq!(listed[1], old_entry);
    add_laptop(&mut devices, &newer_chat).await;
    let missing = blossom.blobs.lock().unwrap().remove(&older_blob).unwrap();
    let status = restore(&mut devices.laptop, &words).await;
    assert_eq!(status.phase, BackupRestorePhase::Partial);
    assert_eq!(status.failed_archives, 0);
    assert_eq!(status.failed_bundles, 1);
    assert_eq!(status.imported_events, 1);
    let reader = storage(&devices.laptop_app);
    assert_eq!(
        reader
            .timeline_message(&hex::encode(newer_chat.as_slice()), &newer_event)
            .unwrap()
            .unwrap()
            .plaintext,
        "newer available history"
    );
    assert!(
        reader
            .timeline_message(&hex::encode(older_chat.as_slice()), &older_event)
            .unwrap()
            .is_none()
    );
    assert!(blossom.reads.lock().unwrap().contains(&older_blob));
    blossom.blobs.lock().unwrap().insert(older_blob, missing);
    assert!(
        devices.laptop.prepare_backup_restore().unwrap().is_none(),
        "a failed step does not keep words for an automatic retry"
    );
    assert!(
        reader
            .timeline_message(&hex::encode(older_chat.as_slice()), &older_event)
            .unwrap()
            .is_none()
    );
    let retried = restore(&mut devices.laptop, &words).await;
    assert_eq!(retried.phase, BackupRestorePhase::Complete);
    assert_eq!(
        retried.imported_events, 1,
        "the newer committed prefix is not imported twice"
    );
    let row = reader
        .timeline_message(&hex::encode(older_chat.as_slice()), &older_event)
        .unwrap()
        .unwrap();
    assert_eq!(row.plaintext, "before the backup");
    assert!(
        matches!(row.history_import_provenance, Some(HistoryImportProvenance::Backup(source)) if source.backup_id == older_id)
    );
}

/// A legacy 12-word v1 key in storage/roster continues writing `"v": 1` backups
/// that restore cleanly via the 12-word BIP-39 phrase on another device.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_12_word_v1_backup_writes_and_restores_end_to_end() {
    let blossom = local_blossom();
    let mut devices = phone_and_laptop_on(MarmotDeployment {
        new_group_media_endpoints: vec![blossom.url.clone()],
        ..MarmotDeployment::white_noise()
    })
    .await;
    let v1_words = legacy_v1_words([0x15; RECOVERY_V1_ENTROPY_LEN]);
    storage(&devices.phone_app)
        .keep_recovery_key(&v1_words.public)
        .unwrap();
    let chat = devices
        .phone
        .create_group("legacy v1 chat", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let message_id = send_text(&mut devices.phone, &chat, "from legacy v1 backup").await;
    write_backup(&mut devices.phone).await;

    add_laptop(&mut devices, &chat).await;
    let status = restore(&mut devices.laptop, &v1_words).await;
    assert_eq!(status.phase, BackupRestorePhase::Complete);
    assert_eq!(status.imported_events, 1);

    let reader = storage(&devices.laptop_app);
    let row = reader
        .timeline_message(&hex::encode(chat.as_slice()), &message_id)
        .unwrap()
        .unwrap();
    assert_eq!(row.plaintext, "from legacy v1 backup");
    assert!(matches!(
        row.history_import_provenance,
        Some(HistoryImportProvenance::Backup(source))
            if source.recovery_public_key == v1_words.public
    ));
    let availability = devices.laptop.backup_history_availability(&chat).unwrap();
    assert_eq!(availability.len(), 1);
    assert_eq!(availability[0].recovery_public_key, v1_words.public);
    assert_eq!(availability[0].recovery_public_key.len(), 32);
}

/// Upgrading recovery words from 12-word v1 to 24-word v2 keeps both keys'
/// backup catalogs and provenance independent: restoring old v1 words and new
/// v2 words both work on the same account and expose distinct availability hints.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upgrading_v1_to_v2_preserves_independent_catalogs_and_restores_both() {
    let blossom = local_blossom();
    let mut devices = phone_and_laptop_on(MarmotDeployment {
        new_group_media_endpoints: vec![blossom.url.clone()],
        ..MarmotDeployment::white_noise()
    })
    .await;
    let v1_words = legacy_v1_words([0x21; RECOVERY_V1_ENTROPY_LEN]);
    storage(&devices.phone_app)
        .keep_recovery_key(&v1_words.public)
        .unwrap();
    let chat = devices
        .phone
        .create_group("upgraded chat", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let v1_message_id = send_text(&mut devices.phone, &chat, "history before v2 upgrade").await;
    write_backup(&mut devices.phone).await;

    // Upgrade to 24-word v2 recovery words and write a fresh v2 backup with new history.
    let v2_words = confirm_words(&mut devices.phone).await;
    assert_eq!(
        v2_words.public.len(),
        cgka_engine::recovery_key::RECOVERY_KEY_V2_DEFAULT_TAGGED_LEN
    );
    let v2_message_id = send_text(&mut devices.phone, &chat, "history after v2 upgrade").await;
    due_now(&devices.phone);
    write_backup(&mut devices.phone).await;

    add_laptop(&mut devices, &chat).await;
    let v1_status = restore(&mut devices.laptop, &v1_words).await;
    assert_eq!(v1_status.phase, BackupRestorePhase::Complete);
    assert_eq!(v1_status.imported_events, 1);

    let v2_status = restore(&mut devices.laptop, &v2_words).await;
    assert_eq!(v2_status.phase, BackupRestorePhase::Complete);
    assert_eq!(v2_status.imported_events, 1);

    let reader = storage(&devices.laptop_app);
    let chat_hex = hex::encode(chat.as_slice());
    let row_v1 = reader
        .timeline_message(&chat_hex, &v1_message_id)
        .unwrap()
        .unwrap();
    assert_eq!(row_v1.plaintext, "history before v2 upgrade");
    assert!(matches!(
        row_v1.history_import_provenance,
        Some(HistoryImportProvenance::Backup(source)) if source.recovery_public_key == v1_words.public
    ));
    let row_v2 = reader
        .timeline_message(&chat_hex, &v2_message_id)
        .unwrap()
        .unwrap();
    assert_eq!(row_v2.plaintext, "history after v2 upgrade");
    assert!(matches!(
        row_v2.history_import_provenance,
        Some(HistoryImportProvenance::Backup(source)) if source.recovery_public_key == v2_words.public
    ));

    let availability = devices.laptop.backup_history_availability(&chat).unwrap();
    let mut keys: Vec<Vec<u8>> = availability
        .into_iter()
        .map(|entry| entry.recovery_public_key)
        .collect();
    let mut expected = vec![v1_words.public, v2_words.public];
    keys.sort();
    expected.sort();
    assert_eq!(keys, expected);
}

/// After an MLS `ReInit`, a backup carries the link from the replaced group
/// to the one that replaced it, and a device that joined only the newer
/// group restores both groups' history as one conversation. An archive
/// written before the link restores as before: the replaced group's history
/// stays out. A restore stopped after its first import keeps that import
/// whole, link and rows together, and the next restore adds nothing twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backup_written_after_a_reinit_restores_both_groups_as_one_conversation() {
    use super::super::history_delivery::conversation;
    use crate::tests::reinit_continuity::{record_and_stitch_reinit, record_reinit_origin};
    let blossom = local_blossom();
    let (mut devices, old, words) = lone_writer(&blossom).await;
    let before = first_message(&devices.phone, &old);
    let new = devices
        .phone
        .create_group("team, upgraded", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let after = send_text(&mut devices.phone, &new, "after the upgrade").await;
    let (old_hex, new_hex) = (hex::encode(old.as_slice()), hex::encode(new.as_slice()));
    write_backup(&mut devices.phone).await;
    let (_, unlinked) = read_backup(
        &blossom,
        &pointer(&devices.relay, &words.public)[0],
        &words.public,
    );
    assert_eq!((unlinked.v, unlinked.lineage), (1, None));

    record_and_stitch_reinit(&mut devices.phone, &old, &new, 0x0021);
    let old_epoch = storage(&devices.phone_app)
        .list_reinit_continuity_edges()
        .unwrap()[0]
        .old_group_epoch;
    add_laptop(&mut devices, &new).await;
    record_reinit_origin(&devices.laptop, &new, &old, old_epoch);
    let status = restore(&mut devices.laptop, &words).await;
    assert_eq!(status.phase, BackupRestorePhase::Complete);
    assert_eq!(status.imported_events, 1, "only the held group's history");
    let reader = storage(&devices.laptop_app);
    assert!(
        reader
            .timeline_message(&old_hex, &before)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        conversation(&devices.laptop_app, &new_hex),
        vec![after.clone()]
    );

    age_backups(&devices.phone, &devices.relay, &words.public, 2 * DAY).await;
    due_now(&devices.phone);
    write_backup(&mut devices.phone).await;
    // List only the new backup: the re-dated old one no longer matches its
    // own index.
    let (entry, linked) = pointer(&devices.relay, &words.public)
        .into_iter()
        .map(|entry| {
            let index = read_backup(&blossom, &entry, &words.public).1;
            (entry, index)
        })
        .find(|(_, index)| index.lineage.is_some())
        .expect("the new backup links the groups");
    publish_pointer(&devices.phone, &devices.relay, &words.public, vec![entry]).await;
    assert_eq!(linked.v, 2);
    assert_eq!(
        linked.lineage(),
        [ReInitLink {
            predecessor: old_hex.clone(),
            successor: new_hex.clone(),
            old_epoch,
            ciphersuite: 0x0021,
        }]
    );

    devices
        .laptop
        .begin_backup_restore(BackupRestoreWords::new(words.phrase.clone()))
        .unwrap();
    while devices.laptop.backup_restore_status().imported_events == 0 {
        let work = devices
            .laptop
            .prepare_backup_restore()
            .unwrap()
            .expect("the replaced group's blob is still to come");
        devices.laptop.finish_backup_restore(work.run().await);
    }
    assert_eq!(
        reader.reinit_lineage_chain_hex(&new_hex).unwrap(),
        vec![old_hex.clone(), new_hex.clone()]
    );
    assert!(
        reader
            .timeline_message(&old_hex, &before)
            .unwrap()
            .is_some()
    );
    // The laptop's own backup, written before it opens again, carries the
    // group it just linked and that link.
    let laptop_words = confirm_words(&mut devices.laptop).await;
    write_backup(&mut devices.laptop).await;
    let (_, laptop_index) = read_backup(
        &blossom,
        &pointer(&devices.relay, &laptop_words.public)[0],
        &laptop_words.public,
    );
    assert!(laptop_index.chats.iter().any(|chat| chat.chat == old_hex));
    assert_eq!(laptop_index.lineage(), linked.lineage());

    drop(devices.laptop);
    devices.laptop_app.close_storage().unwrap();
    let reopened = device_group_app_at(&devices._dirs[1], devices.relay.clone());
    let plane = MarmotRelayPlane::new(None, devices.relay.clone());
    devices.laptop = reopened
        .local_client_with_relay_plane_and_hydration("alice", &plane, None, true, None)
        .await
        .unwrap();
    devices.laptop_app = reopened;
    let status = restore(&mut devices.laptop, &words).await;
    assert_eq!(status.phase, BackupRestorePhase::Complete);
    assert_eq!(status.imported_events, 0, "everything was already restored");
    assert_eq!(
        conversation(&devices.laptop_app, &new_hex),
        vec![before.clone(), after]
    );
    assert!(matches!(
        storage(&devices.laptop_app)
            .app_event_import_provenance(&old_hex, &before)
            .unwrap(),
        Some(HistoryImportProvenance::Backup(_))
    ));
    assert!(
        devices
            .laptop_app
            .groups("alice")
            .unwrap()
            .iter()
            .all(|group| group.group_id_hex != old_hex),
        "the replaced group is no chat of its own"
    );
}

/// A post-quantum account's backup (mdk#4233). The writer sits in a `0x0020`
/// device group whose roster carries its Recovery Key v2, and backs up its
/// `0x0020` chat; the device group itself is not in the backup. A laptop in
/// that device group, added to the chat, restores the chat's history from the
/// words and keeps messaging there in both directions.
#[cfg(feature = "pq-ciphersuites-experimental")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pq_backup_restores_a_pq_chat_and_the_restored_device_keeps_messaging() {
    const PQ_SUITE: u16 = 0x0020;
    let blossom = local_blossom();
    let mut devices = pq_phone_and_laptop_on(MarmotDeployment {
        new_group_media_endpoints: vec![blossom.url.clone()],
        ..MarmotDeployment::white_noise()
    })
    .await;
    let words = confirm_words(&mut devices.phone).await;
    let chat = devices
        .phone
        .create_group("team", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    assert_eq!(
        devices.phone.runtime.group_ciphersuite_id(&chat).unwrap(),
        PQ_SUITE
    );
    let chat_hex = hex::encode(chat.as_slice());
    let first = send_text(&mut devices.phone, &chat, "before the backup").await;

    devices
        .laptop
        .dev_record_confirmed_device_link(devices.link.clone())
        .unwrap();
    let group = devices
        .phone
        .dev_create_device_group(devices.link.clone())
        .await
        .unwrap();
    deliver_all(&mut devices.laptop, &devices.relay).await;
    for device in [&devices.phone, &devices.laptop] {
        assert_eq!(
            device.runtime.group_ciphersuite_id(&group).unwrap(),
            PQ_SUITE
        );
    }
    let account = roster(&devices.laptop, &group).account;
    assert_eq!(account.backup_writer, Some(slot_of(&devices.phone)));
    let recovery_key = account
        .recovery_public_key
        .expect("the founding carries the kept recovery key");
    assert_eq!(recovery_key, words.public);
    assert_eq!(
        recovery_key_version(&recovery_key),
        Some(RecoveryKeyVersion::V2)
    );

    write_backup(&mut devices.phone).await;
    let entries = pointer(&devices.relay, &words.public);
    assert_eq!(entries.len(), 1);
    let (_, index) = read_backup(&blossom, &entries[0], &words.public);
    assert_eq!(
        index
            .chats
            .iter()
            .map(|entry| entry.chat.as_str())
            .collect::<Vec<_>>(),
        [chat_hex.as_str()],
        "the backup holds the chat, not the device group"
    );

    add_laptop(&mut devices, &chat).await;
    assert_eq!(
        devices.laptop.runtime.group_ciphersuite_id(&chat).unwrap(),
        PQ_SUITE
    );
    let reader = storage(&devices.laptop_app);
    assert!(
        reader
            .timeline_message(&chat_hex, &first)
            .unwrap()
            .is_none(),
        "the laptop joined after the message"
    );
    let status = restore(&mut devices.laptop, &words).await;
    assert_eq!(status.phase, BackupRestorePhase::Complete);
    assert_eq!(status.imported_events, 1);
    assert_eq!(
        reader
            .timeline_message(&chat_hex, &first)
            .unwrap()
            .unwrap()
            .plaintext,
        "before the backup"
    );

    let reply = send_text(&mut devices.laptop, &chat, "after the restore").await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert_eq!(
        storage(&devices.phone_app)
            .timeline_message(&chat_hex, &reply)
            .unwrap()
            .unwrap()
            .plaintext,
        "after the restore"
    );
    let next = send_text(&mut devices.phone, &chat, "and back").await;
    deliver_all(&mut devices.laptop, &devices.relay).await;
    assert_eq!(
        reader
            .timeline_message(&chat_hex, &next)
            .unwrap()
            .unwrap()
            .plaintext,
        "and back"
    );
}
