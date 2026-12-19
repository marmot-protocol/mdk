use super::*;
#[cfg(test)]
use crate::SqliteAccountStorage;
use crate::base::test_support::sample_group;
use crate::{
    SelfMembership, SqlCipherKey, StoredAccountGroup, StoredAccountGroupComponent,
    StoredAccountState, StoredAppEvent,
};
use cgka_traits::app_components::{
    GROUP_AVATAR_URL_COMPONENT, GROUP_AVATAR_URL_COMPONENT_ID, GroupAvatarUrlV1,
    encode_group_avatar_url_v1,
};
use cgka_traits::app_event::{
    AppMessageRetentionDecision, EVENT_REF_TAG, GROUP_SYSTEM_TYPE_ADMIN_ADDED,
    GROUP_SYSTEM_TYPE_ADMIN_REMOVED, GROUP_SYSTEM_TYPE_GROUP_RENAMED,
    GROUP_SYSTEM_TYPE_MEMBER_ADDED, GROUP_SYSTEM_TYPE_MEMBER_LEFT,
    GROUP_SYSTEM_TYPE_MEMBER_REMOVED, GROUP_SYSTEM_TYPE_TAG, MARMOT_APP_EVENT_KIND_CHAT,
    MARMOT_APP_EVENT_KIND_GROUP_SYSTEM, MARMOT_APP_EVENT_KIND_REACTION,
};
use cgka_traits::storage::{LeaveRequest, LeaveRequestStorage};
use cgka_traits::types::{EpochId, GroupId};

const LOCAL: &str = "aa";
const REMOTE: &str = "bb";
const GROUP: &str = "11";
const MAX_FUTURE_SKEW_SECS: u64 = 5 * 60;

fn group() -> StoredAccountGroup {
    StoredAccountGroup {
        group_id_hex: GROUP.to_owned(),
        endpoint: "relay".to_owned(),
        profile_name: "Marmot Lab".to_owned(),
        profile_description: String::new(),
        image_hash_hex: String::new(),
        image_key_hex: String::new(),
        image_nonce_hex: String::new(),
        image_upload_key_hex: String::new(),
        image_media_type: None,
        admin_keys_hex: String::new(),
        archived: false,
        pending_confirmation: false,
        member_count: None,
        direct_member_ids_hex: None,
        presentation_member_ids_hex: None,
        welcomer_account_id_hex: None,
        via_welcome_message_id_hex: None,
        nostr_routing_last_epoch: 0,
        prior_nostr_routes: Vec::new(),
        self_membership: SelfMembership::Member,
        reinitialized: false,
        components: Vec::new(),
    }
}

fn chat(id: &str, sender: &str, at: u64, plaintext: &str) -> StoredAppEvent {
    chat_with_tags(id, sender, at, plaintext, Vec::new())
}

fn chat_with_tags(
    id: &str,
    sender: &str,
    at: u64,
    plaintext: &str,
    tags: Vec<Vec<String>>,
) -> StoredAppEvent {
    StoredAppEvent {
        group_id_hex: GROUP.to_owned(),
        message_id_hex: id.to_owned(),
        source_message_id_hex: Some(format!("source-{id}")),
        source_epoch: None,
        direction: if sender == LOCAL { "sent" } else { "received" }.to_owned(),
        sender: sender.to_owned(),
        plaintext: plaintext.to_owned(),
        kind: MARMOT_APP_EVENT_KIND_CHAT,
        tags,
        recorded_at: at,
        received_at: at,
        origin_commit_id: None,
        moderation_grant: false,
    }
}

fn group_system(
    id: &str,
    sender: &str,
    at: u64,
    system_type: &str,
    plaintext: &str,
) -> StoredAppEvent {
    StoredAppEvent {
        group_id_hex: GROUP.to_owned(),
        message_id_hex: id.to_owned(),
        source_message_id_hex: None,
        source_epoch: Some(at),
        direction: "system".to_owned(),
        sender: sender.to_owned(),
        plaintext: plaintext.to_owned(),
        kind: MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
        tags: vec![vec![
            GROUP_SYSTEM_TYPE_TAG.to_owned(),
            system_type.to_owned(),
        ]],
        recorded_at: at,
        received_at: at,
        origin_commit_id: Some(format!("commit-{id}")),
        moderation_grant: false,
    }
}

/// Classifier that never matches; used by tests that exercise unread counting
/// without caring about mention detection.
fn no_mentions(_plaintext: &str, _tags: &[Vec<String>]) -> bool {
    false
}

/// Test classifier independent of nostr parsing: a message mentions LOCAL when
/// it carries a `["p", LOCAL]` tag or names LOCAL inline in its plaintext. This
/// validates the counting/windowing logic while the real nostr/NIP-21 parsing
/// is unit-tested in marmot-app.
fn mentions_local(plaintext: &str, tags: &[Vec<String>]) -> bool {
    tags.iter().any(|tag| {
        tag.first().map(String::as_str) == Some("p")
            && tag.get(1).map(String::as_str) == Some(LOCAL)
    }) || plaintext.contains(LOCAL)
}

fn reaction(id: &str, sender: &str, target: &str, at: u64) -> StoredAppEvent {
    StoredAppEvent {
        group_id_hex: GROUP.to_owned(),
        message_id_hex: id.to_owned(),
        source_message_id_hex: Some(format!("source-{id}")),
        source_epoch: None,
        direction: "received".to_owned(),
        sender: sender.to_owned(),
        plaintext: "+".to_owned(),
        kind: MARMOT_APP_EVENT_KIND_REACTION,
        tags: vec![vec![EVENT_REF_TAG.to_owned(), target.to_owned()]],
        recorded_at: at,
        received_at: at,
        origin_commit_id: None,
        moderation_grant: false,
    }
}

fn setup_store_with_group(group: StoredAccountGroup) -> SqliteAccountStorage {
    let store = SqliteAccountStorage::in_memory().unwrap();
    store
        .app_storage()
        .save_account_projection_state(
            &StoredAccountState {
                label: "alice".to_owned(),
                groups: vec![group],
                ..StoredAccountState::default()
            },
            256,
            MAX_FUTURE_SKEW_SECS,
        )
        .unwrap();
    store
}

fn setup_store() -> SqliteAccountStorage {
    setup_store_with_group(group())
}

fn assert_preview_retention(
    store: &SqliteAccountStorage,
    message_id: &str,
    expected: (Option<u64>, Option<u64>),
) {
    let app = store.app_storage();
    let mut rows = app.chat_list_rows(ChatListQuery::default()).unwrap();
    rows.push(app.chat_list_row(GROUP).unwrap().unwrap());
    rows.extend(
        crate::base::test_support::chat_list_window_page(&app, crate::ChatListView::Chats, 10)
            .unwrap()
            .rows,
    );
    let direct = app.direct_conversation_candidate_rows(REMOTE).unwrap();
    assert_eq!(direct.len(), 1);
    rows.extend(direct);
    assert_eq!(rows.len(), 4);
    for row in rows {
        let preview = row.last_message.unwrap();
        assert_eq!(preview.message_id_hex, message_id);
        assert_eq!(
            (preview.retention_seconds, preview.retention_expires_at),
            expected
        );
    }
    let latest = latest_chat_list_activity_in_chain_tx(&store.lock().unwrap(), &[GROUP.to_owned()])
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            latest.preview.retention_seconds,
            latest.preview.retention_expires_at
        ),
        expected
    );
}

fn retention_store() -> SqliteAccountStorage {
    let mut direct = group();
    direct.profile_name.clear();
    direct.member_count = Some(2);
    direct.direct_member_ids_hex = Some(vec![LOCAL.to_owned(), REMOTE.to_owned()]);
    setup_store_with_group(direct)
}

#[test]
fn chat_preview_retention_reads_preserve_every_pinned_state() {
    for decision in [
        None,
        Some(AppMessageRetentionDecision::new(10, 0)),
        Some(AppMessageRetentionDecision::new(10, 300)),
        Some(AppMessageRetentionDecision::new(u64::MAX, 1)),
    ] {
        let store = retention_store();
        let app = store.app_storage();
        app.record_app_event_with_retention(&chat("message", REMOTE, 10, "hello"), decision)
            .unwrap();
        app.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();
        let expected = (
            decision.map(|d| d.retention_seconds),
            decision.and_then(|d| d.expires_at),
        );
        assert_preview_retention(&store, "message", expected);
        app.rebuild_message_timeline_for_group(GROUP).unwrap();
        app.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();
        assert_preview_retention(&store, "message", expected);
    }
}

#[test]
fn chat_preview_retention_uses_each_message_decision_before_and_after_prune() {
    let store = retention_store();
    let app = store.app_storage();
    // A was sent under five minutes; B under thirty seconds. Both remain in
    // storage at read time, even though B's deadline has passed.
    for (id, at, seconds) in [("a", 10, 300), ("b", 20, 30)] {
        app.record_app_event_with_retention(
            &chat(id, REMOTE, at, id),
            Some(AppMessageRetentionDecision::new(at, seconds)),
        )
        .unwrap();
    }
    app.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();
    assert_preview_retention(&store, "b", (Some(30), Some(50)));
    // Reading exposes the exact expired deadline rather than hiding the row.
    // Once B is pruned, A still carries its own five-minute decision.
    app.secure_prune_expired_app_events(GROUP, 50, LOCAL, &no_mentions)
        .unwrap();
    assert_preview_retention(&store, "a", (Some(300), Some(310)));
}

#[test]
fn chat_preview_retention_finalization_is_visible_without_rebuilding_chat_rows() {
    let store = retention_store();
    let app = store.app_storage();
    let mut pending = chat("pending", LOCAL, 50, "hello");
    pending.source_message_id_hex = None;
    app.record_app_event(&pending).unwrap();
    app.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();
    assert_preview_retention(&store, "pending", (None, None));
    app.finalize_app_event_source_retention(
        GROUP,
        "pending",
        Some("source-pending"),
        9,
        AppMessageRetentionDecision::new(50, 300),
    )
    .unwrap();
    assert_preview_retention(&store, "pending", (Some(300), Some(350)));
}

/// Preview work stays bounded for accepted history and displaced pending sends.
#[test]
fn preview_query_work() {
    use rusqlite::StatementStatus;
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static PREVIEW_STEPS: AtomicUsize = AtomicUsize::new(0);
    static HIGH_WATER_STEPS: AtomicUsize = AtomicUsize::new(0);

    for direction in ["received", "sent", "pending-after"] {
        let store = setup_store();
        if direction == "pending-after" {
            store
                .app_storage()
                .record_app_event(&chat("accepted-first", REMOTE, 0, "first"))
                .unwrap();
        }
        let mut seeded = 0;
        let mut baseline = 0;
        for count in [100, 1_000] {
            cgka_traits::StorageProvider::with_transaction(&store, |store| {
                for index in seeded..count {
                    let mut event = chat(&format!("history-{index}"), REMOTE, index, "history");
                    event.direction = if direction == "pending-after" {
                        "sent"
                    } else {
                        direction
                    }
                    .to_owned();
                    if direction != "received" {
                        event.source_message_id_hex = None;
                    }
                    store.app_storage().record_app_event(&event)?;
                }
                if direction != "pending-after" {
                    store.app_storage().record_app_event(&chat(
                        &format!("accepted-{count}"),
                        REMOTE,
                        count,
                        "latest",
                    ))?;
                }
                Ok::<_, cgka_traits::StorageError>(())
            })
            .unwrap();
            seeded = count;
            store
                .app_storage()
                .refresh_chat_list_row(LOCAL, GROUP, &mentions_local)
                .unwrap();
            PREVIEW_STEPS.store(0, Ordering::Relaxed);
            HIGH_WATER_STEPS.store(0, Ordering::Relaxed);
            {
                let mut conn = store.lock().unwrap();
                conn.flush_prepared_statement_cache();
                conn.trace_v2(
                    TraceEventCodes::SQLITE_TRACE_PROFILE,
                    Some(|event: TraceEvent<'_>| {
                        let TraceEvent::Profile(statement, _) = event else {
                            return;
                        };
                        let sql = statement.sql();
                        let steps = statement.get_status(StatementStatus::VmStep) as usize;
                        if sql.starts_with("SELECT preview.message_id_hex") {
                            PREVIEW_STEPS.store(steps, Ordering::Relaxed);
                        } else if sql.starts_with("SELECT accepted_activity_insert_order")
                            || sql.starts_with("SELECT MAX(insert_order)")
                            || sql.starts_with("SELECT accepted_source.insert_order")
                        {
                            HIGH_WATER_STEPS.fetch_add(steps, Ordering::Relaxed);
                        }
                    }),
                )
                .unwrap();
            }
            let row = store
                .app_storage()
                .refresh_chat_list_row(LOCAL, GROUP, &mentions_local)
                .unwrap()
                .unwrap();
            store
                .lock()
                .unwrap()
                .trace_v2(TraceEventCodes::empty(), None::<fn(TraceEvent<'_>)>)
                .unwrap();
            assert_eq!(
                row.last_message.unwrap().message_id_hex,
                if direction == "pending-after" {
                    format!("history-{}", count - 1)
                } else {
                    format!("accepted-{count}")
                }
            );
            let steps = PREVIEW_STEPS.load(Ordering::Relaxed);
            eprintln!("direction={direction} count={count} preview_steps={steps}");
            assert!(steps > 0 && steps < 512, "preview steps: {steps}");
            assert!((1..128).contains(&HIGH_WATER_STEPS.load(Ordering::Relaxed)));
            if baseline != 0 {
                assert_eq!(
                    steps, baseline,
                    "retained history must not increase preview work"
                );
            }
            baseline = steps;
        }
    }
}

fn avatar_url_component(url: &str) -> StoredAccountGroupComponent {
    let bytes = encode_group_avatar_url_v1(&GroupAvatarUrlV1 {
        url: url.to_owned(),
        dim: Vec::new(),
        thumbhash: Vec::new(),
    })
    .unwrap();
    StoredAccountGroupComponent {
        component_id: GROUP_AVATAR_URL_COMPONENT_ID,
        component_name: GROUP_AVATAR_URL_COMPONENT.to_owned(),
        component_data_hex: hex::encode(bytes),
    }
}

#[test]
fn created_group_projection_and_chat_list_row_commit_atomically() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    store
        .lock()
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER fail_created_chat_list_row
             BEFORE INSERT ON chat_list_rows
             BEGIN
                 SELECT RAISE(ABORT, 'injected created row failure');
             END;",
        )
        .unwrap();
    let state = StoredAccountState {
        label: "alice".to_owned(),
        groups: vec![group()],
        ..StoredAccountState::default()
    };

    store
        .app_storage()
        .save_account_projection_delta_and_refresh_chat_list_row(
            &state,
            256,
            MAX_FUTURE_SKEW_SECS,
            &[],
            &[],
            LOCAL,
            GROUP,
            &no_mentions,
        )
        .expect_err("the injected chat-list failure must roll back the projection delta");
    assert!(
        store
            .app_storage()
            .load_account_projection_state("alice", 256)
            .unwrap()
            .groups
            .is_empty(),
        "a crash/failure at the remaining app write boundary must expose neither half"
    );

    store
        .lock()
        .unwrap()
        .execute_batch("DROP TRIGGER fail_created_chat_list_row")
        .unwrap();
    let committed = store
        .app_storage()
        .save_account_projection_delta_and_refresh_chat_list_row(
            &state,
            256,
            MAX_FUTURE_SKEW_SECS,
            &[],
            &[],
            LOCAL,
            GROUP,
            &no_mentions,
        )
        .unwrap()
        .expect("created chat-list row");
    assert_eq!(
        store.app_storage().chat_list_row(GROUP).unwrap(),
        Some(committed)
    );
}

#[test]
fn first_row_keeps_preview() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&chat("history", REMOTE, 42, "Already received"))
        .unwrap();
    assert!(store.chat_list_row(GROUP).unwrap().is_none());

    let row = store
        .save_account_projection_delta_and_refresh_chat_list_row(
            &StoredAccountState {
                label: "alice".to_owned(),
                groups: vec![group()],
                ..Default::default()
            },
            256,
            MAX_FUTURE_SKEW_SECS,
            &[],
            &[],
            LOCAL,
            GROUP,
            &no_mentions,
        )
        .unwrap()
        .expect("created chat-list row");

    assert_eq!(row.last_message.as_ref().unwrap().message_id_hex, "history");
    assert_eq!(row.activity_sort_at, 42);
    assert_eq!(row.unread_count, 0);
    assert_eq!(store.chat_list_row(GROUP).unwrap(), Some(row));
}

/// Operational mdk#1487 benchmark for the post-canonical app-local tail.
///
/// Run with an optimized build so the recorded distribution reflects
/// production-shaped encrypted file-backed storage rather than debug code:
///
/// `cargo test -p storage-sqlite file_backed_create_group_tail_benchmark_matrix --release -- --ignored --nocapture`
#[test]
#[ignore = "operational file-backed SQLCipher benchmark"]
fn file_backed_create_group_tail_benchmark_matrix() {
    crate::base::connection::use_production_storage_for_test_process();
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let samples = std::env::var("MDK_CREATE_TAIL_SAMPLES")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(50)
        .max(20);

    for invitees in [1_usize, 8, 32] {
        let baseline = measure_create_tail(samples, invitees, true, false);
        let baseline_with_read = measure_create_tail(samples, invitees, true, true);
        let optimized = measure_create_tail(samples, invitees, false, false);
        tracing::info!(
            target: "storage_sqlite::app::chat_list::tests",
            method = "file_backed_create_group_tail_benchmark_matrix",
            invitees,
            samples,
            baseline_p50_us = percentile_micros(&baseline, 50),
            baseline_p95_us = percentile_micros(&baseline, 95),
            baseline_with_row_read_p50_us = percentile_micros(&baseline_with_read, 50),
            baseline_with_row_read_p95_us = percentile_micros(&baseline_with_read, 95),
            optimized_p50_us = percentile_micros(&optimized, 50),
            optimized_p95_us = percentile_micros(&optimized, 95),
            "measured file-backed create-group local tail"
        );
    }
}

fn measure_create_tail(
    samples: usize,
    invitees: usize,
    baseline: bool,
    include_row_read: bool,
) -> Vec<u128> {
    let dir = tempfile::tempdir().unwrap();
    let key = SqlCipherKey::new(format!(
        "create-tail-benchmark-{invitees}-{baseline}-{include_row_read}"
    ))
    .unwrap();
    let store = SqliteAccountStorage::open_encrypted(dir.path().join("account.sqlite3"), &key)
        .unwrap()
        .app_storage();
    let mut durations = Vec::with_capacity(samples);
    for sample in 0..samples {
        let group_id_hex = format!("{invitees:02x}{sample:062x}");
        let mut created_group = group();
        created_group.group_id_hex = group_id_hex.clone();
        created_group.member_count = Some((invitees + 1) as u64);
        created_group.profile_name = format!("benchmark-{invitees}-{sample}");
        let state = StoredAccountState {
            label: "benchmark".to_owned(),
            groups: vec![created_group],
            ..StoredAccountState::default()
        };
        let pending = (0..invitees)
            .map(|recipient| crate::PendingWelcomeDeliveryRecord {
                size_class: None,
                message_id_hex: format!("{sample:056x}{recipient:08x}"),
                group_id_hex: group_id_hex.clone(),
                recipient_hex: format!("{recipient:064x}"),
                recorded_at: sample as u64,
            })
            .collect::<Vec<_>>();

        let started = std::time::Instant::now();
        if baseline {
            store.record_pending_welcome_deliveries(&pending).unwrap();
            store.save_account_projection_delta_clearing_local_group_deletion_frontiers_and_acking_application_events(
                    &state,
                    256,
                    MAX_FUTURE_SKEW_SECS,
                    &[],
                    &[],
                )
                .unwrap();
            if include_row_read {
                std::hint::black_box(
                    store
                        .refresh_chat_list_row(LOCAL, &group_id_hex, &no_mentions)
                        .unwrap()
                        .expect("legacy read-after-create row"),
                );
            }
        } else {
            std::hint::black_box(
                store
                    .save_account_projection_delta_and_refresh_chat_list_row(
                        &state,
                        256,
                        MAX_FUTURE_SKEW_SECS,
                        &[],
                        &[],
                        LOCAL,
                        &group_id_hex,
                        &no_mentions,
                    )
                    .unwrap()
                    .expect("created chat-list row"),
            );
        }
        durations.push(started.elapsed().as_micros());
    }
    durations
}

fn percentile_micros(samples: &[u128], percentile: usize) -> u128 {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let index = ((sorted.len() - 1) * percentile).div_ceil(100);
    sorted[index]
}

#[test]
fn manual_unread_is_independent_durable_and_cleared_by_mark_read() {
    let store = setup_store().app_storage();
    store
        .record_app_event(&chat("history", REMOTE, 10, "old history"))
        .unwrap();

    // Creating manual state preserves the implicit-read baseline instead of
    // turning retained history into unread incoming messages.
    let mut row = store
        .set_chat_manually_unread(LOCAL, GROUP, true, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert!(row.manually_marked_unread);
    assert!(row.has_unread);
    assert_eq!(row.unread_count, 0);
    assert_eq!(store.account_unread_total().unwrap().unread_count, 0);
    assert_eq!(
        store.account_unread_total().unwrap().unread_conversations,
        1
    );
    assert_eq!(
        store
            .account_unread_total()
            .unwrap()
            .attention_only_conversations,
        1
    );

    store
        .record_app_event(&chat("incoming", REMOTE, 20, "new message"))
        .unwrap();
    row = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert!(row.manually_marked_unread);
    assert_eq!(row.unread_count, 1);

    row = store
        .mark_timeline_message_read(LOCAL, GROUP, "incoming", &no_mentions)
        .unwrap()
        .expect("chat row");
    assert!(!row.manually_marked_unread);
    assert!(!row.has_unread);
    assert_eq!(row.unread_count, 0);

    // Re-read from the durable projection, not the mutation return value.
    let reopened = store.chat_list_row(GROUP).unwrap().expect("chat row");
    assert!(!reopened.manually_marked_unread);
}

#[test]
fn manual_unread_without_history_keeps_the_first_later_delivery_unread() {
    let store = setup_store().app_storage();
    let row = store
        .set_chat_manually_unread(LOCAL, GROUP, true, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert!(row.manually_marked_unread);
    assert_eq!(row.unread_count, 0);

    // Sender timestamps can predate the local wall clock. With no prior
    // message there is no durable read anchor, so this first later-recorded
    // delivery must not be hidden behind the time of the local mark-unread.
    store
        .record_app_event(&chat("first-delivery", REMOTE, 20, "first"))
        .unwrap();
    let row = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(row.unread_count, 1);
    assert!(row.manually_marked_unread);
    assert!(row.has_unread);
}

#[test]
fn clearing_manual_unread_does_not_move_the_message_marker() {
    let store = setup_store().app_storage();
    store
        .initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();
    store
        .record_app_event(&chat("incoming", REMOTE, 20, "new message"))
        .unwrap();
    store
        .set_chat_manually_unread(LOCAL, GROUP, true, &no_mentions)
        .unwrap();

    let row = store
        .set_chat_manually_unread(LOCAL, GROUP, false, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert!(!row.manually_marked_unread);
    assert!(row.has_unread);
    assert_eq!(row.unread_count, 1);
    assert_eq!(row.first_unread_message_id_hex.as_deref(), Some("incoming"));
}

#[test]
fn chat_list_rows_report_effective_mute() {
    let store = setup_store().app_storage();
    store.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();

    let until = unix_now_ms() + 60_000;
    store.set_chat_muted(GROUP, Some(until)).unwrap();
    let timed = store.chat_list_row(GROUP).unwrap().expect("chat row");
    assert!(timed.muted);
    assert_eq!(timed.muted_until_ms, Some(until));

    store.set_chat_muted(GROUP, None).unwrap();
    let indefinite = store.chat_list_row(GROUP).unwrap().expect("chat row");
    assert!(indefinite.muted);
    assert_eq!(indefinite.muted_until_ms, None);

    store
        .set_chat_muted(GROUP, Some(unix_now_ms() - 1))
        .unwrap();
    let expired = store.chat_list_row(GROUP).unwrap().expect("chat row");
    assert!(!expired.muted);
    assert_eq!(expired.muted_until_ms, None);

    store.clear_chat_muted(GROUP).unwrap();
    let cleared = store.chat_list_row(GROUP).unwrap().expect("chat row");
    assert!(!cleared.muted);
    assert_eq!(cleared.muted_until_ms, None);
}

#[test]
fn conversation_kind_uses_durable_current_roster_projection() {
    let mut direct = group();
    direct.profile_name.clear();
    direct.member_count = Some(2);
    let store = setup_store_with_group(direct).app_storage();
    store.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();
    assert_eq!(
        store
            .chat_list_row(GROUP)
            .unwrap()
            .expect("chat row")
            .conversation_kind,
        ChatConversationKind::Direct
    );

    let mut expanded = group();
    expanded.profile_name.clear();
    expanded.member_count = Some(3);
    store
        .save_account_projection_state(
            &StoredAccountState {
                label: "alice".to_owned(),
                groups: vec![expanded],
                ..StoredAccountState::default()
            },
            256,
            MAX_FUTURE_SKEW_SECS,
        )
        .unwrap();
    assert_eq!(
        store
            .chat_list_row(GROUP)
            .unwrap()
            .expect("chat row")
            .conversation_kind,
        ChatConversationKind::Group
    );

    let mut legacy = group();
    legacy.profile_name.clear();
    legacy.member_count = None;
    store
        .save_account_projection_state(
            &StoredAccountState {
                label: "alice".to_owned(),
                groups: vec![legacy],
                ..StoredAccountState::default()
            },
            256,
            MAX_FUTURE_SKEW_SECS,
        )
        .unwrap();
    assert_eq!(
        store
            .chat_list_row(GROUP)
            .unwrap()
            .expect("chat row")
            .conversation_kind,
        ChatConversationKind::Unknown
    );
}

fn direct_row(group_id_hex: &str, activity_sort_at: u64) -> ChatListRow {
    ChatListRow {
        group_id_hex: group_id_hex.to_owned(),
        pinned: false,
        pinned_position: None,
        archived: false,
        pending_confirmation: false,
        lifecycle_state: cgka_traits::GroupLifecycleState::Stable,
        disbanding: false,
        disband_request: None,
        title: group_id_hex.to_owned(),
        group_name: String::new(),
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
        conversation_created_at: activity_sort_at,
        activity_sort_at,
        updated_at: activity_sort_at,
        self_membership: SelfMembership::Member,
        conversation_kind: ChatConversationKind::Direct,
        muted: false,
        muted_until_ms: None,
        leave_requested_at_ms: None,
        leave_blocked: false,
    }
}

fn roster(local: &str, peer: &str) -> Vec<String> {
    vec![local.to_owned(), peer.to_owned()]
}

#[test]
fn select_reusable_direct_conversation_covers_policy_cases() {
    let local = "aa".repeat(32);
    let peer = "bb".repeat(32);
    let other = "cc".repeat(32);
    let mut memberships = std::collections::HashMap::new();
    memberships.insert("active".to_owned(), roster(&local, &peer));
    memberships.insert("older".to_owned(), roster(&local, &peer));
    memberships.insert("left".to_owned(), roster(&local, &peer));
    memberships.insert("removed".to_owned(), roster(&local, &peer));
    memberships.insert("disbanded".to_owned(), roster(&local, &peer));
    memberships.insert("leaving".to_owned(), roster(&local, &peer));
    memberships.insert("disbanding".to_owned(), roster(&local, &peer));
    memberships.insert("named".to_owned(), roster(&local, &peer));
    memberships.insert("other-peer".to_owned(), roster(&local, &other));
    memberships.insert("pending".to_owned(), roster(&local, &peer));
    memberships.insert("archived".to_owned(), roster(&local, &peer));

    assert!(
        select_reusable_direct_conversation(&[], &local, &peer, &memberships).is_none(),
        "no match"
    );
    assert!(
        select_reusable_direct_conversation(
            &[direct_row("active", 20)],
            &local,
            &"dd".repeat(32),
            &memberships
        )
        .is_none(),
        "unknown peer"
    );

    let active = select_reusable_direct_conversation(
        &[direct_row("active", 20)],
        &local,
        &peer,
        &memberships,
    )
    .expect("active match");
    assert_eq!(active.group_id_hex, "active");
    assert!(active.reusable);
    assert_eq!(active.self_membership, SelfMembership::Member);
    assert_eq!(
        active.lifecycle_state,
        cgka_traits::GroupLifecycleState::Stable
    );

    let mut left = direct_row("left", 30);
    left.self_membership = SelfMembership::Left;
    assert!(
        select_reusable_direct_conversation(&[left], &local, &peer, &memberships).is_none(),
        "left groups are not reusable"
    );

    let mut removed = direct_row("removed", 30);
    removed.self_membership = SelfMembership::Removed;
    assert!(
        select_reusable_direct_conversation(&[removed], &local, &peer, &memberships).is_none(),
        "removed groups are not reusable"
    );

    let mut disbanded = direct_row("disbanded", 30);
    disbanded.lifecycle_state = cgka_traits::GroupLifecycleState::Disbanded;
    assert!(
        select_reusable_direct_conversation(&[disbanded], &local, &peer, &memberships).is_none(),
        "disbanded groups are not reusable"
    );

    let mut leaving = direct_row("leaving", 30);
    leaving.leave_requested_at_ms = Some(1);
    assert!(
        select_reusable_direct_conversation(&[leaving], &local, &peer, &memberships).is_none(),
        "pending leave is not reusable"
    );

    let mut disbanding = direct_row("disbanding", 30);
    disbanding.disbanding = true;
    assert!(
        select_reusable_direct_conversation(&[disbanding], &local, &peer, &memberships).is_none(),
        "disbanding groups are not reusable"
    );

    let mut named = direct_row("named", 40);
    named.group_name = "Team".to_owned();
    named.conversation_kind = ChatConversationKind::Group;
    assert!(
        select_reusable_direct_conversation(&[named], &local, &peer, &memberships).is_none(),
        "named groups are not direct"
    );

    assert!(
        select_reusable_direct_conversation(
            &[direct_row("other-peer", 40)],
            &local,
            &peer,
            &memberships
        )
        .is_none(),
        "direct group with a different peer is not a match"
    );

    let mut pending = direct_row("pending", 15);
    pending.pending_confirmation = true;
    let pending = select_reusable_direct_conversation(&[pending], &local, &peer, &memberships)
        .expect("pending invite remains reusable");
    assert!(pending.reusable);
    assert!(pending.pending_confirmation);

    let mut archived = direct_row("archived", 10);
    archived.archived = true;
    let archived = select_reusable_direct_conversation(&[archived], &local, &peer, &memberships)
        .expect("archived direct remains reusable");
    assert!(archived.reusable);
    assert!(archived.archived);

    let selected = select_reusable_direct_conversation(
        &[direct_row("older", 10), direct_row("active", 20)],
        &local,
        &peer,
        &memberships,
    )
    .expect("duplicate historical groups pick durable activity order");
    assert_eq!(selected.group_id_hex, "active");
    assert_eq!(selected.activity_sort_at, 20);

    let tied = select_reusable_direct_conversation(
        &[direct_row("zz", 20), direct_row("aa", 20)],
        &local,
        &peer,
        &{
            let mut tied = memberships.clone();
            tied.insert("aa".to_owned(), roster(&local, &peer));
            tied.insert("zz".to_owned(), roster(&local, &peer));
            tied
        },
    )
    .expect("activity ties break on group id");
    assert_eq!(tied.group_id_hex, "aa");

    assert!(
        select_reusable_direct_conversation(
            &[direct_row("other-peer", 40)],
            &local,
            &local,
            &memberships
        )
        .is_none(),
        "the account is never its own peer"
    );
    assert!(
        select_reusable_direct_conversation(
            &[direct_row("no-roster", 50)],
            &local,
            &peer,
            &memberships
        )
        .is_none(),
        "a row with no known roster is not a match"
    );
}

fn hex_id(byte: u8, len: usize) -> String {
    hex::encode(vec![byte; len])
}

fn direct_group(group_id_hex: &str, local: &str, peer: &str) -> StoredAccountGroup {
    StoredAccountGroup {
        group_id_hex: group_id_hex.to_owned(),
        profile_name: String::new(),
        member_count: Some(2),
        direct_member_ids_hex: Some(vec![local.to_owned(), peer.to_owned()]),
        ..group()
    }
}

#[test]
fn direct_conversation_candidate_rows_are_keyed_by_peer() {
    let local = hex_id(0xaa, 32);
    let peer = hex_id(0xbb, 32);
    let other = hex_id(0xcc, 32);
    let match_id = hex_id(0x11, 16);
    let older_match_id = hex_id(0x10, 16);
    let named_id = hex_id(0x22, 16);
    let expanded_id = hex_id(0x33, 16);

    let mut named = group();
    named.group_id_hex = named_id.clone();
    named.profile_name = "Team".to_owned();
    named.member_count = Some(2);
    named.direct_member_ids_hex = Some(vec![local.clone(), peer.clone()]);

    let mut expanded = group();
    expanded.group_id_hex = expanded_id;
    expanded.profile_name.clear();
    expanded.member_count = Some(3);

    let mut groups = vec![
        direct_group(&older_match_id, &local, &peer),
        direct_group(&match_id, &local, &peer),
        named,
        expanded,
    ];
    for index in 0..20u8 {
        groups.push(direct_group(
            &hex_id(0x40 + index, 16),
            &local,
            &hex_id(0xd0 + index, 32),
        ));
    }

    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    app.save_account_projection_state(
        &StoredAccountState {
            label: "alice".to_owned(),
            groups,
            ..StoredAccountState::default()
        },
        256,
        MAX_FUTURE_SKEW_SECS,
    )
    .unwrap();
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "UPDATE account_groups
             SET conversation_created_at = CASE group_id_hex
                 WHEN ?1 THEN 100
                 WHEN ?2 THEN 300
                 ELSE 200
             END",
            rusqlite::params![older_match_id, match_id],
        )
        .unwrap();
    }
    app.refresh_chat_list_rows(&local, &no_mentions).unwrap();

    let candidates = app.direct_conversation_candidate_rows(&peer).unwrap();
    assert_eq!(
        candidates
            .iter()
            .map(|row| row.group_id_hex.as_str())
            .collect::<Vec<_>>(),
        vec![match_id.as_str(), older_match_id.as_str()],
        "other-peer DMs, named chats, and 3+ member chats must not enter the candidate set"
    );
    assert!(
        candidates
            .iter()
            .all(|row| row.conversation_kind == ChatConversationKind::Direct)
    );
    assert!(
        app.direct_conversation_candidate_rows(&other)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        app.unindexed_direct_conversation_group_ids().unwrap(),
        Vec::<String>::new()
    );
    let loaded = app
        .load_account_projection_state("alice", 16)
        .unwrap()
        .groups
        .into_iter()
        .find(|group| group.group_id_hex == match_id)
        .expect("matching direct group");
    let mut loaded_members = loaded.direct_member_ids_hex.expect("persisted members");
    loaded_members.sort();
    let mut expected_members = vec![local, peer];
    expected_members.sort();
    assert_eq!(loaded_members, expected_members);

    let plan = store
        .lock()
        .unwrap()
        .prepare(&format!(
            "EXPLAIN QUERY PLAN {}",
            direct_conversation_candidate_sql()
        ))
        .unwrap()
        .query_map(rusqlite::params![hex_id(0xbb, 32)], |row| {
            row.get::<_, String>(3)
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
        .join("\n")
        .to_ascii_lowercase();
    assert!(
        plan.contains("idx_direct_conversation_members_member"),
        "peer lookup must be driven by the member index: {plan}"
    );
    assert!(
        !plan.contains("scan chat_list_rows") && !plan.contains("scan account_groups"),
        "peer lookup must not full-scan chat tables: {plan}"
    );
}

/// A direct chat with a queued leave reads as leaving, so it is not reused.
#[test]
fn direct_conversation_candidates_carry_a_queued_leave() {
    let local = hex_id(0xaa, 32);
    let peer = hex_id(0xbb, 32);
    let group_id = hex_id(0x11, 16);
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    app.save_account_projection_state(
        &StoredAccountState {
            label: "alice".to_owned(),
            groups: vec![direct_group(&group_id, &local, &peer)],
            ..StoredAccountState::default()
        },
        256,
        MAX_FUTURE_SKEW_SECS,
    )
    .unwrap();
    app.refresh_chat_list_rows(&local, &no_mentions).unwrap();
    let memberships = HashMap::from([(group_id.clone(), roster(&local, &peer))]);
    let reusable = |candidates: &[ChatListRow]| {
        select_reusable_direct_conversation(candidates, &local, &peer, &memberships)
    };
    assert!(reusable(&app.direct_conversation_candidate_rows(&peer).unwrap()).is_some());

    let engine_id = hex::decode(&group_id).unwrap();
    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO cgka_groups(id, epoch, record) VALUES (?1, 0, x'00')",
            [&engine_id],
        )
        .unwrap();
    store
        .put_leave_request(&LeaveRequest {
            group_id: GroupId::new(engine_id),
            requested_at_ms: 123,
            last_proposed_epoch: None,
            blocked: None,
        })
        .unwrap();
    let candidates = app.direct_conversation_candidate_rows(&peer).unwrap();
    assert_eq!(candidates[0].leave_requested_at_ms, Some(123));
    assert!(reusable(&candidates).is_none());
}

#[test]
fn unindexed_direct_conversation_group_ids_skip_malformed_hex() {
    let local = hex_id(0xaa, 32);
    let peer = hex_id(0xbb, 32);
    let valid_id = hex_id(0x11, 16);
    let mut malformed = direct_group("not-hex", &local, &peer);
    malformed.direct_member_ids_hex = None;
    let mut valid = direct_group(&valid_id, &local, &peer);
    valid.direct_member_ids_hex = None;
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .save_account_projection_state(
            &StoredAccountState {
                label: "alice".to_owned(),
                groups: vec![malformed, valid],
                ..StoredAccountState::default()
            },
            256,
            MAX_FUTURE_SKEW_SECS,
        )
        .unwrap();
    store.refresh_chat_list_rows(&local, &no_mentions).unwrap();
    assert_eq!(
        store.unindexed_direct_conversation_group_ids().unwrap(),
        vec![valid_id]
    );
}

#[test]
fn direct_conversation_candidate_rows_follow_activity_not_pin_order() {
    let local = hex_id(0xaa, 32);
    let peer = hex_id(0xbb, 32);
    let older_id = hex_id(0x11, 16);
    let newer_id = hex_id(0x22, 16);
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    app.save_account_projection_state(
        &StoredAccountState {
            label: "alice".to_owned(),
            groups: vec![
                direct_group(&older_id, &local, &peer),
                direct_group(&newer_id, &local, &peer),
            ],
            ..StoredAccountState::default()
        },
        256,
        MAX_FUTURE_SKEW_SECS,
    )
    .unwrap();
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "UPDATE account_groups
             SET conversation_created_at = CASE group_id_hex
                 WHEN ?1 THEN 100
                 WHEN ?2 THEN 300
             END",
            rusqlite::params![older_id, newer_id],
        )
        .unwrap();
    }
    app.refresh_chat_list_rows(&local, &no_mentions).unwrap();
    app.set_chat_pinned(&older_id, true).unwrap();

    let chat_list = app
        .chat_list_rows(ChatListQuery::default())
        .unwrap()
        .into_iter()
        .map(|row| row.group_id_hex)
        .collect::<Vec<_>>();
    assert_eq!(
        chat_list,
        vec![older_id.clone(), newer_id.clone()],
        "visible chat list is pin-first"
    );

    let candidates = app
        .direct_conversation_candidate_rows(&peer)
        .unwrap()
        .into_iter()
        .map(|row| row.group_id_hex)
        .collect::<Vec<_>>();
    assert_eq!(
        candidates,
        vec![newer_id, older_id],
        "reuse candidates follow durable activity, not local pin order"
    );
}

#[test]
fn latest_preview_carries_exact_media_and_delivery_projection() {
    let store = setup_store().app_storage();
    let mut pending = chat_with_tags(
        "pending",
        LOCAL,
        10,
        "",
        vec![vec!["imeta".to_owned(), "m image/png".to_owned()]],
    );
    pending.source_message_id_hex = None;
    store.record_app_event(&pending).unwrap();

    let row = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    let preview = row.last_message.expect("latest preview");
    assert_eq!(preview.message_id_hex, "pending");
    assert_eq!(
        preview.delivery_state,
        ChatListMessageDeliveryState::Pending
    );
    assert!(preview.media_json.is_some());

    store
        .invalidate_app_event_by_message_id(GROUP, "pending", "local_publish_failed")
        .unwrap();
    let failed = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row")
        .last_message
        .expect("failed preview");
    assert_eq!(failed.message_id_hex, "pending");
    assert_eq!(failed.delivery_state, ChatListMessageDeliveryState::Failed);

    // A bare re-record — relay redelivery, backfill replay, rejoin
    // reprocessing — is not evidence that the send reached the group, so the
    // preview stays failed.
    pending.source_message_id_hex = Some("source-after-replay".to_owned());
    store.record_app_event(&pending).unwrap();
    let replayed = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row")
        .last_message
        .expect("replayed preview");
    assert_eq!(replayed.message_id_hex, "pending");
    assert_eq!(
        replayed.delivery_state,
        ChatListMessageDeliveryState::Failed
    );

    // A successful retry does clear it. A resend inside the same second mints
    // the same NIP-01 id, so the send path re-records this very row and only
    // then calls `clear_local_publish_failure` — that order, because the fresh
    // send intent is the evidence the bare re-record above lacks, and the
    // tombstone must stand until the revival itself commits. The chat row must
    // transition that exact preview back to delivered rather than waiting for a
    // different message to replace it.
    pending.source_message_id_hex = Some("source-after-retry".to_owned());
    store.record_app_event(&pending).unwrap();
    store
        .clear_local_publish_failure(GROUP, "pending")
        .unwrap()
        .expect("a retracted local send clears");
    let retried = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row")
        .last_message
        .expect("retried preview");
    assert_eq!(retried.message_id_hex, "pending");
    assert_eq!(
        retried.delivery_state,
        ChatListMessageDeliveryState::Delivered
    );

    store
        .record_app_event(&chat("delivered", LOCAL, 20, "replacement"))
        .unwrap();
    let delivered = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row")
        .last_message
        .expect("delivered preview");
    assert_eq!(delivered.message_id_hex, "delivered");
    assert_eq!(
        delivered.delivery_state,
        ChatListMessageDeliveryState::Delivered
    );
}

#[test]
fn never_messaged_rows_sort_by_creation_then_group_id_across_rebuilds() {
    let second_group = StoredAccountGroup {
        group_id_hex: "22".to_owned(),
        profile_name: "Second".to_owned(),
        ..group()
    };
    let tied_group = StoredAccountGroup {
        group_id_hex: "33".to_owned(),
        profile_name: "Tied".to_owned(),
        ..group()
    };
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    app.save_account_projection_state(
        &StoredAccountState {
            label: "alice".to_owned(),
            groups: vec![group(), second_group, tied_group],
            ..StoredAccountState::default()
        },
        256,
        MAX_FUTURE_SKEW_SECS,
    )
    .unwrap();
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "UPDATE account_groups
             SET conversation_created_at = CASE group_id_hex
                 WHEN ?1 THEN 100
                 WHEN ?2 THEN 200
                 WHEN ?3 THEN 100
             END",
            params![GROUP, "22", "33"],
        )
        .unwrap();
    }

    app.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();
    let before = app.chat_list_rows(crate::ChatListQuery::default()).unwrap();
    assert_eq!(
        before
            .iter()
            .map(|row| row.group_id_hex.as_str())
            .collect::<Vec<_>>(),
        vec!["22", GROUP, "33"]
    );
    assert_eq!(before[0].conversation_created_at, 200);
    assert_eq!(before[0].activity_sort_at, 200);
    assert_eq!(before[1].conversation_created_at, 100);
    assert_eq!(before[1].activity_sort_at, 100);

    let semantic_before = before
        .iter()
        .map(|row| {
            (
                row.group_id_hex.clone(),
                row.conversation_created_at,
                row.activity_sort_at,
            )
        })
        .collect::<Vec<_>>();
    {
        let conn = store.lock().unwrap();
        conn.execute("UPDATE chat_list_rows SET updated_at = 4000000000", [])
            .unwrap();
    }
    app.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();
    let after = app.chat_list_rows(crate::ChatListQuery::default()).unwrap();
    let semantic_after = after
        .iter()
        .map(|row| {
            (
                row.group_id_hex.clone(),
                row.conversation_created_at,
                row.activity_sort_at,
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(semantic_after, semantic_before);
}

#[test]
fn visible_activity_survives_read_metadata_membership_and_secure_prune_updates() {
    for mark_read in [false, true] {
        let store = setup_store();
        let app = store.app_storage();
        {
            let conn = store.lock().unwrap();
            conn.execute(
                "UPDATE account_groups SET conversation_created_at = 5 WHERE group_id_hex = ?1",
                params![GROUP],
            )
            .unwrap();
        }
        app.initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
            .unwrap();
        app.record_app_event(&chat("visible", REMOTE, 100, "semantic activity"))
            .unwrap();
        let mut row = app
            .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
            .unwrap()
            .expect("chat row");
        assert_eq!(row.conversation_created_at, 5);
        assert_eq!(row.activity_sort_at, 100);
        assert_eq!(row.unread_count, 1);

        if mark_read {
            row = app
                .mark_timeline_message_read(LOCAL, GROUP, "visible", &no_mentions)
                .unwrap()
                .expect("chat row");
            assert_eq!(row.unread_count, 0);
            assert_eq!(row.activity_sort_at, 100);
        }

        let mut renamed = group();
        renamed.profile_name = "Renamed Lab".to_owned();
        renamed
            .components
            .push(avatar_url_component("https://cdn.example.com/new.png"));
        app.save_account_projection_state(
            &StoredAccountState {
                label: "alice".to_owned(),
                groups: vec![renamed],
                ..StoredAccountState::default()
            },
            256,
            MAX_FUTURE_SKEW_SECS,
        )
        .unwrap();
        app.set_group_self_membership(GROUP, SelfMembership::Removed)
            .unwrap();
        row = app
            .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
            .unwrap()
            .expect("chat row");
        assert_eq!(row.conversation_created_at, 5);
        assert_eq!(row.activity_sort_at, 100);

        app.secure_prune_app_events_before(GROUP, 101, LOCAL, &no_mentions)
            .unwrap();
        row = app.chat_list_row(GROUP).unwrap().expect("chat row");
        assert_eq!(row.last_message, None);
        assert_eq!(row.unread_count, 0);
        assert_eq!(row.unread_mention_count, 0);
        assert_eq!(row.first_unread_message_id_hex, None);
        assert_eq!(row.activity_sort_at, 100);

        if mark_read {
            // A read cursor is durable source history: even if projection repair
            // must recreate the row after pruning, it recovers the last visible
            // activity rather than falling back to conversation creation.
            let conn = store.lock().unwrap();
            conn.execute(
                "DELETE FROM chat_list_rows WHERE group_id_hex = ?1",
                params![GROUP],
            )
            .unwrap();
        }
        app.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();
        row = app.chat_list_row(GROUP).unwrap().expect("chat row");
        assert_eq!(row.last_message, None);
        assert_eq!(row.conversation_created_at, 5);
        assert_eq!(row.activity_sort_at, 100);

        app.record_app_event(&chat("new-visible", REMOTE, 200, "new activity"))
            .unwrap();
        row = app
            .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
            .unwrap()
            .expect("chat row");
        assert_eq!(row.activity_sort_at, 200);

        app.invalidate_app_event_by_message_id(GROUP, "new-visible", "LosingBranch")
            .unwrap();
        row = app
            .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
            .unwrap()
            .expect("chat row");
        assert_eq!(row.last_message, None);
        assert_eq!(row.activity_sort_at, 100);
    }
}

#[test]
fn retained_pruned_anchor_survives_a_real_rebuild_cycle() {
    // A securely pruned message leaves an explicit internal retained-activity
    // floor. This proves the compatibility seam between that durable floor and
    // `rebuild_chat_list_row_for_group_tx`: a retained anchor whose preview has
    // been pruned must survive a real `refresh_chat_list_rows` cycle rather than
    // being overwritten with the conversation-creation fallback.
    let store = setup_store();

    // Emulate the post-prune state directly: the public and retained anchors are
    // 350 and creation is 5, but there is no kind-9 preview in the timeline.
    // A read cursor at 300 is the only other durable history below the anchor.
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "UPDATE account_groups SET conversation_created_at = 5 WHERE group_id_hex = ?1",
            params![GROUP],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO conversation_read_state (
                group_id_hex, last_read_message_id_hex, last_read_timeline_at,
                initialized_at, updated_at
             ) VALUES (?1, 'pruned-message', 300, 0, 300)",
            params![GROUP],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO chat_list_rows (
                group_id_hex, conversation_created_at, activity_sort_at, updated_at
             ) VALUES (?1, 5, 350, 500)",
            params![GROUP],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO chat_activity_anchors (group_id_hex, retained_activity_sort_at)
             VALUES (?1, 350)",
            params![GROUP],
        )
        .unwrap();
    }

    // A full rebuild (app warm-up path) must retain the migrated anchor: the
    // preview is gone but its durable position stays, and the recompute floor
    // (max(read cursor 300, creation 5) = 300) does not lower it.
    store
        .app_storage()
        .refresh_chat_list_rows(LOCAL, &no_mentions)
        .unwrap();
    let row = store
        .app_storage()
        .chat_list_row(GROUP)
        .unwrap()
        .expect("chat row");
    assert_eq!(row.last_message, None);
    assert_eq!(row.conversation_created_at, 5);
    assert_eq!(row.activity_sort_at, 350);

    // The completeness check must treat the retained-then-rebuilt row as current,
    // so ensure is a no-op rather than perpetually rebuilding.
    store
        .app_storage()
        .ensure_chat_list_rows(LOCAL, &no_mentions)
        .unwrap();
    let after_ensure = store
        .app_storage()
        .chat_list_row(GROUP)
        .unwrap()
        .expect("chat row");
    assert_eq!(after_ensure.activity_sort_at, 350);

    // Now introduce a visible message strictly above the retained anchor; the
    // rebuild must advance to it, proving preservation is a floor, not a freeze.
    store
        .app_storage()
        .record_app_event(&chat("newer", REMOTE, 400, "newer activity"))
        .unwrap();
    let advanced = store
        .app_storage()
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(advanced.activity_sort_at, 400);
}

#[test]
fn refresh_chat_list_row_returns_refreshed_single_group_projection() {
    let store = setup_store().app_storage();

    store
        .record_app_event(&chat("latest", REMOTE, 10, "single row"))
        .unwrap();

    let row = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");

    assert_eq!(row.group_id_hex, GROUP);
    assert_eq!(
        row.last_message
            .as_ref()
            .map(|message| message.message_id_hex.as_str()),
        Some("latest")
    );
    assert_eq!(
        store
            .refresh_chat_list_row(LOCAL, "missing-group", &no_mentions)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .initialize_chat_read_state(LOCAL, "missing-group", &no_mentions)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .set_chat_manually_unread(LOCAL, "missing-group", true, &no_mentions)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .refresh_chat_list_row_for_messages(
                LOCAL,
                "missing-group",
                &["latest".to_owned()],
                &no_mentions
            )
            .unwrap(),
        None
    );
}

/// Initializing read state again keeps the marker instead of marking the
/// backlog read.
#[test]
fn initializing_read_state_again_keeps_the_marker() {
    let store = setup_store().app_storage();
    store
        .initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();
    store
        .record_app_event(&chat("unread", REMOTE, 10, "after first open"))
        .unwrap();

    let row = store
        .initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(row.unread_count, 1);
    assert_eq!(row.first_unread_message_id_hex.as_deref(), Some("unread"));
}

#[test]
fn refresh_chat_list_row_projects_group_avatar_url() {
    let mut group = group();
    group
        .components
        .push(avatar_url_component("https://cdn.example.com/group.png"));
    let store = setup_store_with_group(group);

    let row = store
        .app_storage()
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");

    assert_eq!(
        row.avatar_url.as_deref(),
        Some("https://cdn.example.com/group.png")
    );
}

#[test]
fn chat_list_reads_cached_projection_without_rebuilding() {
    let store = setup_store().app_storage();
    store
        .record_app_event(&chat("old", REMOTE, 10, "cached"))
        .unwrap();

    assert_eq!(
        store
            .chat_list_rows(crate::ChatListQuery::default())
            .unwrap(),
        Vec::new()
    );

    store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap();
    let row = store
        .chat_list_rows(crate::ChatListQuery::default())
        .unwrap()
        .pop()
        .expect("chat row");
    assert_eq!(row.last_message.as_ref().unwrap().message_id_hex, "old");

    store
        .record_app_event(&chat("new", REMOTE, 11, "not refreshed yet"))
        .unwrap();
    let row = store
        .chat_list_rows(crate::ChatListQuery::default())
        .unwrap()
        .pop()
        .expect("chat row");
    assert_eq!(row.last_message.as_ref().unwrap().message_id_hex, "old");

    store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap();
    let row = store
        .chat_list_rows(crate::ChatListQuery::default())
        .unwrap()
        .pop()
        .expect("chat row");
    assert_eq!(row.last_message.as_ref().unwrap().message_id_hex, "new");
}

#[test]
fn ensure_chat_list_rows_backfills_missing_projection_rows() {
    let store = setup_store().app_storage();
    store
        .record_app_event(&chat("latest", REMOTE, 10, "backfilled"))
        .unwrap();

    store.ensure_chat_list_rows(LOCAL, &no_mentions).unwrap();
    let row = store
        .chat_list_rows(crate::ChatListQuery::default())
        .unwrap()
        .pop()
        .expect("chat row");

    assert_eq!(row.group_id_hex, GROUP);
    assert_eq!(row.last_message.as_ref().unwrap().message_id_hex, "latest");
}

#[test]
fn ensure_chat_list_rows_rebuilds_stale_account_group_rows() {
    let store = setup_store();
    let app = store.app_storage();
    app.refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap();
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "UPDATE account_groups
                 SET profile_name = ?1
                 WHERE group_id_hex = ?2",
            params!["Renamed Lab", GROUP],
        )
        .unwrap();
    }

    app.ensure_chat_list_rows(LOCAL, &no_mentions).unwrap();
    let row = app
        .chat_list_rows(crate::ChatListQuery::default())
        .unwrap()
        .pop()
        .expect("chat row");

    assert_eq!(row.title, "Renamed Lab");
    assert_eq!(row.group_name, "Renamed Lab");
}

#[test]
fn ensure_chat_list_rows_repairs_drifted_self_membership() {
    // A membership change writes `account_groups.self_membership` but does not
    // itself rebuild the projection (and the 0022 migration leaves existing
    // rows at the default 'member'). The open-path completeness check must
    // treat a row whose denormalized membership disagrees with
    // `account_groups` as stale and rebuild it.
    let store = setup_store().app_storage();
    store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap();
    assert_eq!(
        store.chat_list_row(GROUP).unwrap().unwrap().self_membership,
        SelfMembership::Member
    );

    // Flip only the source of truth, leaving the projection row stale.
    store
        .set_group_self_membership(GROUP, SelfMembership::Removed)
        .unwrap();

    store.ensure_chat_list_rows(LOCAL, &no_mentions).unwrap();

    let row = store.chat_list_row(GROUP).unwrap().expect("chat row");
    assert_eq!(row.self_membership, SelfMembership::Removed);
}

#[test]
fn ensure_chat_list_rows_treats_unknown_self_membership_as_normalized() {
    // Forward-compat: a newer schema could persist a `self_membership` value
    // this version doesn't know. `SelfMembership::from_storage` normalizes the
    // unknown to `Member`, so a rebuild stores 'member'. The completeness check
    // must compare against that same normalized value (like the sibling `title`
    // CASE) — otherwise it sees 'member' != '<unknown>' forever and rebuilds the
    // whole projection on every open.
    let store = setup_store();
    let app = store.app_storage();
    app.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();

    {
        let conn = store.lock().unwrap();
        conn.execute(
            "UPDATE account_groups SET self_membership = 'future_state' WHERE group_id_hex = ?1",
            params![GROUP],
        )
        .unwrap();
        // A far-future timestamp makes a spurious rebuild observable: a rebuild
        // resets `updated_at` to wall-clock now, which is in the past.
        conn.execute(
            "UPDATE chat_list_rows SET updated_at = 4000000000 WHERE group_id_hex = ?1",
            params![GROUP],
        )
        .unwrap();
    }

    app.ensure_chat_list_rows(LOCAL, &no_mentions).unwrap();

    let row = app.chat_list_row(GROUP).unwrap().expect("chat row");
    assert_eq!(row.self_membership, SelfMembership::Member);
    assert_eq!(
        row.updated_at, 4_000_000_000,
        "an unknown membership normalizes to the stored 'member', so the \
         completeness check must treat the row as fresh and not rebuild it"
    );
}

#[test]
fn ensure_chat_list_rows_rebuilds_stale_message_rows() {
    let store = setup_store().app_storage();
    store
        .record_app_event(&chat("old", REMOTE, 10, "old preview"))
        .unwrap();
    store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap();
    store
        .record_app_event(&chat("new", REMOTE, 11, "new preview"))
        .unwrap();

    store.ensure_chat_list_rows(LOCAL, &no_mentions).unwrap();
    let row = store
        .chat_list_rows(crate::ChatListQuery::default())
        .unwrap()
        .pop()
        .expect("chat row");

    let last_message = row.last_message.expect("last message");
    assert_eq!(last_message.message_id_hex, "new");
    assert_eq!(last_message.plaintext, "new preview");
}

#[test]
fn ensure_chat_list_rows_rebuilds_stale_read_state_rows() {
    let store = setup_store();
    let app = store.app_storage();
    app.record_app_event(&chat("unread", REMOTE, 10, "needs read state"))
        .unwrap();
    app.refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap();
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "INSERT INTO conversation_read_state (
                    group_id_hex, last_read_message_id_hex, last_read_timeline_at,
                    initialized_at, updated_at
                 )
                 VALUES (?1, NULL, NULL, 0, 1)",
            params![GROUP],
        )
        .unwrap();
        conn.execute(
            "UPDATE chat_list_rows SET updated_at = 0 WHERE group_id_hex = ?1",
            params![GROUP],
        )
        .unwrap();
    }

    app.ensure_chat_list_rows(LOCAL, &no_mentions).unwrap();
    let row = app
        .chat_list_rows(crate::ChatListQuery::default())
        .unwrap()
        .pop()
        .expect("chat row");

    assert_eq!(row.unread_count, 1);
    assert_eq!(row.first_unread_message_id_hex.as_deref(), Some("unread"));
}

#[test]
fn chat_list_read_state_and_preview_follow_canonical_epoch_order() {
    let store = setup_store().app_storage();
    store
        .initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();
    let mut epoch_seven = chat("message-7", REMOTE, 200, "epoch seven");
    epoch_seven.source_epoch = Some(7);
    store.record_app_event(&epoch_seven).unwrap();
    let mut epoch_eight = chat("message-8", REMOTE, 150, "epoch eight");
    epoch_eight.source_epoch = Some(8);
    store.record_app_event(&epoch_eight).unwrap();

    let row = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(row.last_message.unwrap().message_id_hex, "message-8");

    let row = store
        .mark_timeline_message_read(LOCAL, GROUP, "message-7", &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(row.unread_count, 1);
    assert_eq!(
        row.first_unread_message_id_hex.as_deref(),
        Some("message-8")
    );

    store
        .mark_timeline_message_read(LOCAL, GROUP, "message-8", &no_mentions)
        .unwrap();
    let row = store
        .mark_timeline_message_read(LOCAL, GROUP, "message-7", &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(
        row.last_read_message_id_hex.as_deref(),
        Some("message-8"),
        "a later wall timestamp from an older epoch must not move the marker backward"
    );
    assert_eq!(row.unread_count, 0);
}

#[test]
fn latest_preview_orders_pending_and_accepted_sends() {
    // A send no relay accepted has no source id, even when its source epoch
    // is already set: the epoch is captured at encryption time.
    fn pending(id: &str, at: u64, source_epoch: Option<u64>) -> StoredAppEvent {
        let mut event = chat(id, LOCAL, at, "pending send");
        event.source_message_id_hex = None;
        event.source_epoch = source_epoch;
        event
    }
    fn delivered(id: &str, at: u64, source_epoch: u64) -> StoredAppEvent {
        let mut event = chat(id, LOCAL, at, "delivered send");
        event.source_epoch = Some(source_epoch);
        event
    }
    let mut replayed = delivered("delivered", 100, 7);
    replayed.received_at = 200;
    use ChatListMessageDeliveryState::{Delivered, Pending};
    for (case, events, expected_id, expected_state) in [
        (
            "a newer delivered send replaces an older pending one",
            vec![
                pending("pending", 100, None),
                delivered("delivered", 100, 7),
            ],
            "delivered",
            Delivered,
        ),
        (
            "a newer pending send replaces an older delivered one",
            vec![
                delivered("delivered", 100, 7),
                pending("pending", 100, None),
            ],
            "pending",
            Pending,
        ),
        (
            "a missing source id marks a send pending despite its source epoch",
            vec![
                delivered("delivered", 100, 8),
                pending("pending", 100, Some(7)),
            ],
            "pending",
            Pending,
        ),
        (
            "a replayed older delivered send does not displace a newer pending one",
            vec![
                delivered("delivered", 100, 7),
                pending("pending", 150, None),
                replayed,
            ],
            "pending",
            Pending,
        ),
        (
            "among pending sends the newer clock wins over the newer insertion",
            vec![
                pending("stale", 1_000, None),
                chat("accepted", REMOTE, 100, "accepted"),
                pending("newer-clock", 50, None),
                pending("newer-insertion", 40, None),
            ],
            "newer-clock",
            Pending,
        ),
    ] {
        let store = setup_store().app_storage();
        for event in &events {
            store.record_app_event(event).unwrap();
        }
        let preview = store
            .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
            .unwrap()
            .expect("chat row")
            .last_message
            .expect("latest preview");
        assert_eq!(preview.message_id_hex, expected_id, "{case}");
        assert_eq!(preview.delivery_state, expected_state, "{case}");
    }
}

#[test]
fn legacy_read_state_uses_canonical_first_unread_order_across_refresh_paths() {
    let store = setup_store();
    let app = store.app_storage();
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "INSERT INTO conversation_read_state (
                group_id_hex, last_read_message_id_hex, last_read_timeline_at,
                initialized_at, updated_at
             ) VALUES (?1, 'marker', 5, 0, 1)",
            params![GROUP],
        )
        .unwrap();
    }

    let mut higher_epoch = chat("higher-epoch", REMOTE, 10, "earlier wall clock");
    higher_epoch.source_epoch = Some(8);
    app.record_app_event(&higher_epoch).unwrap();
    let mut lower_epoch = chat("lower-epoch", REMOTE, 20, "later wall clock");
    lower_epoch.source_epoch = Some(7);
    app.record_app_event(&lower_epoch).unwrap();

    let rebuilt = app
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(
        rebuilt.first_unread_message_id_hex.as_deref(),
        Some("lower-epoch")
    );

    let targeted = app
        .refresh_chat_list_row_for_messages(
            LOCAL,
            GROUP,
            &["higher-epoch".to_owned()],
            &no_mentions,
        )
        .unwrap()
        .expect("chat row");
    assert_eq!(
        targeted.first_unread_message_id_hex,
        rebuilt.first_unread_message_id_hex
    );
}

#[test]
fn ensure_repairs_a_stale_pending_preview_after_newer_authenticated_activity() {
    let store = setup_store().app_storage();
    let mut pending = chat("pending", LOCAL, 100, "older pending send");
    pending.source_message_id_hex = None;
    pending.source_epoch = None;
    store.record_app_event(&pending).unwrap();
    store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap();

    let mut delivered = chat("delivered", LOCAL, 100, "newer delivered send");
    delivered.source_epoch = Some(7);
    store.record_app_event(&delivered).unwrap();
    assert_eq!(
        store
            .chat_list_row(GROUP)
            .unwrap()
            .and_then(|row| row.last_message)
            .map(|message| message.message_id_hex),
        Some("pending".to_owned()),
        "the fixture must start with the stale persisted preview"
    );

    store.ensure_chat_list_rows(LOCAL, &no_mentions).unwrap();

    assert_eq!(
        store
            .chat_list_row(GROUP)
            .unwrap()
            .and_then(|row| row.last_message)
            .map(|message| message.message_id_hex),
        Some("delivered".to_owned())
    );
}

#[test]
fn group_system_read_marker_preserves_same_epoch_canonical_phase() {
    let store = setup_store().app_storage();
    store
        .initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();

    let mut marker = group_system(
        "system-marker",
        REMOTE,
        200,
        GROUP_SYSTEM_TYPE_ADMIN_ADDED,
        "role changed",
    );
    marker.source_epoch = Some(7);
    store.record_app_event(&marker).unwrap();
    store
        .mark_timeline_message_read(LOCAL, GROUP, "system-marker", &no_mentions)
        .unwrap();

    let mut later_chat = chat("same-epoch-chat", REMOTE, 100, "later canonical phase");
    later_chat.source_epoch = Some(7);
    store.record_app_event(&later_chat).unwrap();

    let row = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(
        row.last_read_message_id_hex.as_deref(),
        Some("system-marker")
    );
    assert_eq!(row.unread_count, 1);
    assert_eq!(
        row.first_unread_message_id_hex.as_deref(),
        Some("same-epoch-chat")
    );
}

#[test]
fn read_marker_follows_pending_send_into_authenticated_history() {
    let store = setup_store().app_storage();
    let mut pending = chat("pending", LOCAL, 500, "optimistic send");
    pending.source_message_id_hex = None;
    pending.source_epoch = None;
    store.record_app_event(&pending).unwrap();
    store
        .initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();

    pending.source_message_id_hex = Some("source-pending".to_owned());
    pending.source_epoch = Some(7);
    store.record_app_event(&pending).unwrap();

    let mut incoming = chat("incoming", REMOTE, 100, "newer authenticated message");
    incoming.source_epoch = Some(8);
    store.record_app_event(&incoming).unwrap();

    let row = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(row.last_read_message_id_hex.as_deref(), Some("pending"));
    assert_eq!(row.unread_count, 1);
    assert_eq!(row.first_unread_message_id_hex.as_deref(), Some("incoming"));
}

#[test]
fn failed_pending_read_marker_does_not_hide_authenticated_history() {
    let store = setup_store().app_storage();
    for epoch in 1..=8 {
        let mut accepted = chat(
            &format!("accepted-{epoch}"),
            REMOTE,
            epoch * 10,
            "accepted history",
        );
        accepted.source_epoch = Some(epoch);
        store.record_app_event(&accepted).unwrap();
    }
    store
        .initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();

    let mut pending = chat("pending", LOCAL, 500, "optimistic send");
    pending.source_message_id_hex = None;
    pending.source_epoch = None;
    store.record_app_event(&pending).unwrap();
    store
        .invalidate_app_event_by_message_id(GROUP, "pending", "local_publish_failed")
        .unwrap();

    let row = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(row.unread_count, 0);
    assert_eq!(row.last_read_message_id_hex.as_deref(), Some("accepted-8"));

    let mut incoming = chat("incoming", REMOTE, 100, "authenticated message");
    incoming.source_epoch = Some(9);
    store.record_app_event(&incoming).unwrap();

    let row = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(row.last_read_message_id_hex.as_deref(), Some("accepted-8"));
    assert_eq!(row.unread_count, 1);
    assert_eq!(row.first_unread_message_id_hex.as_deref(), Some("incoming"));
}

#[test]
fn pruned_read_marker_keeps_canonical_epoch_anchor() {
    let store = setup_store();
    let app = store.app_storage();
    app.initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();

    let mut marker = chat("marker", REMOTE, 150, "newer epoch");
    marker.source_epoch = Some(8);
    app.record_app_event(&marker).unwrap();
    app.mark_timeline_message_read(LOCAL, GROUP, "marker", &no_mentions)
        .unwrap();

    {
        let conn = store.lock().unwrap();
        conn.execute(
            "DELETE FROM message_timeline
             WHERE group_id_hex = ?1 AND message_id_hex = ?2",
            params![GROUP, "marker"],
        )
        .unwrap();
    }

    let mut late_older = chat("late-older", REMOTE, 900, "older epoch");
    late_older.source_epoch = Some(7);
    app.record_app_event(&late_older).unwrap();

    let row = app
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(row.unread_count, 0);
    assert_eq!(row.last_read_message_id_hex.as_deref(), Some("marker"));

    let row = app
        .mark_timeline_message_read(LOCAL, GROUP, "late-older", &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(row.last_read_message_id_hex.as_deref(), Some("marker"));
    assert_eq!(row.last_read_timeline_at, Some(150));
}

#[test]
fn failed_local_send_does_not_replace_delivered_preview_after_prune_or_ensure() {
    let store = setup_store();
    let app = store.app_storage();
    let mut pruned = chat("pruned", REMOTE, 10, "expired history");
    pruned.source_epoch = Some(6);
    app.record_app_event(&pruned).unwrap();
    let mut failed = chat("failed", LOCAL, 300, "did not reach the group");
    failed.source_message_id_hex = None;
    app.record_app_event(&failed).unwrap();
    app.invalidate_app_event_by_message_id(GROUP, "failed", "local_publish_failed")
        .unwrap();

    let mut delivered = chat("delivered", REMOTE, 150, "accepted history");
    delivered.source_epoch = Some(8);
    app.record_app_event(&delivered).unwrap();

    app.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();
    let row = app.chat_list_row(GROUP).unwrap().expect("chat row");
    assert_eq!(
        row.last_message
            .as_ref()
            .map(|message| message.message_id_hex.as_str()),
        Some("delivered")
    );

    app.secure_prune_app_events_before(GROUP, 20, LOCAL, &no_mentions)
        .unwrap();
    let after_prune = app.chat_list_row(GROUP).unwrap().expect("chat row");
    assert_eq!(
        after_prune
            .last_message
            .as_ref()
            .map(|message| message.message_id_hex.as_str()),
        Some("delivered")
    );

    {
        let conn = store.lock().unwrap();
        assert!(
            chat_list_projection_complete_tx(&conn).unwrap(),
            "failed-send preview priority must match the completeness query"
        );
    }
    app.ensure_chat_list_rows(LOCAL, &no_mentions).unwrap();
    let after_ensure = app.chat_list_row(GROUP).unwrap().expect("chat row");
    assert_eq!(
        after_ensure
            .last_message
            .as_ref()
            .map(|message| message.message_id_hex.as_str()),
        Some("delivered")
    );
}

#[test]
fn secure_prune_does_not_resurrect_a_pending_preview_displaced_by_accepted_activity() {
    let store = setup_store();
    let app = store.app_storage();
    let mut pending = chat("pending", LOCAL, 300, "older unresolved send");
    pending.source_message_id_hex = None;
    pending.source_epoch = None;
    app.record_app_event(&pending).unwrap();

    let mut accepted = chat("accepted", REMOTE, 10, "newer accepted activity");
    accepted.source_epoch = Some(7);
    app.record_app_event(&accepted).unwrap();

    let before = app
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(
        before
            .last_message
            .as_ref()
            .map(|message| message.message_id_hex.as_str()),
        Some("accepted")
    );

    app.secure_prune_app_events_before(GROUP, 20, LOCAL, &no_mentions)
        .unwrap();

    let after_prune = app.chat_list_row(GROUP).unwrap().expect("chat row");
    assert!(
        after_prune.last_message.is_none(),
        "the older pending send must stay displaced after its accepted witness is pruned"
    );
    let accepted_high_water = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT accepted_activity_insert_order
             FROM chat_activity_anchors
             WHERE group_id_hex = ?1",
            params![GROUP],
            |row| row.get::<_, i64>(0),
        )
        .unwrap();
    assert!(accepted_high_water > 0);

    app.ensure_chat_list_rows(LOCAL, &no_mentions).unwrap();
    assert!(
        app.chat_list_row(GROUP)
            .unwrap()
            .expect("rebuilt chat row")
            .last_message
            .is_none(),
        "projection repair must preserve the durable pending demotion"
    );
}

#[test]
fn secure_prune_keeps_chat_preview_on_canonical_latest_epoch() {
    let store = setup_store().app_storage();
    let mut pruned = chat("pruned", REMOTE, 10, "old");
    pruned.source_epoch = Some(6);
    store.record_app_event(&pruned).unwrap();
    let mut epoch_seven = chat("message-7", REMOTE, 200, "epoch seven");
    epoch_seven.source_epoch = Some(7);
    store.record_app_event(&epoch_seven).unwrap();
    let mut epoch_eight = chat("message-8", REMOTE, 150, "epoch eight");
    epoch_eight.source_epoch = Some(8);
    store.record_app_event(&epoch_eight).unwrap();

    let before = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(before.last_message.unwrap().message_id_hex, "message-8");

    store
        .secure_prune_app_events_before(GROUP, 20, LOCAL, &no_mentions)
        .unwrap();

    let after = store.chat_list_row(GROUP).unwrap().expect("chat row");
    assert_eq!(after.last_message.unwrap().message_id_hex, "message-8");
}

#[test]
fn unread_starts_after_first_open_and_advances_by_visible_kind9() {
    let store = setup_store().app_storage();
    store
        .record_app_event(&chat("old", REMOTE, 10, "before first open"))
        .unwrap();

    let row = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(row.group_id_hex, GROUP);
    assert_eq!(row.title, "Marmot Lab");
    assert_eq!(row.unread_count, 0);
    assert_eq!(row.last_message.as_ref().unwrap().message_id_hex, "old");

    store
        .initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();
    store
        .record_app_event(&reaction("reaction", REMOTE, "old", 11))
        .unwrap();
    store
        .record_app_event(&chat("new", REMOTE, 12, "after first open"))
        .unwrap();

    let row = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(row.unread_count, 1);
    assert_eq!(row.first_unread_message_id_hex.as_deref(), Some("new"));

    store
        .mark_timeline_message_read(LOCAL, GROUP, "new", &no_mentions)
        .unwrap();
    let row = store
        .chat_list_rows(crate::ChatListQuery::default())
        .unwrap()
        .pop()
        .expect("chat row");
    assert_eq!(row.unread_count, 0);
    assert_eq!(row.last_read_message_id_hex.as_deref(), Some("new"));
}

#[test]
fn remote_group_system_event_advances_preview_unread_and_read_marker() {
    let store = setup_store().app_storage();
    store
        .record_app_event(&chat("old", REMOTE, 10, "before role change"))
        .unwrap();
    store
        .initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();

    let system_at = unix_now_seconds() + 1;
    let payload = r#"{"v":1,"system_type":"admin_added","text":"Admin added"}"#;
    store
        .record_app_event(&group_system(
            "made-admin",
            REMOTE,
            system_at,
            GROUP_SYSTEM_TYPE_ADMIN_ADDED,
            payload,
        ))
        .unwrap();
    let row = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");

    let preview = row.last_message.expect("group-system preview");
    assert_eq!(preview.message_id_hex, "made-admin");
    assert_eq!(preview.kind, MARMOT_APP_EVENT_KIND_GROUP_SYSTEM);
    assert_eq!(preview.plaintext, payload);
    assert_eq!(row.activity_sort_at, system_at);
    assert_eq!(row.unread_count, 1);
    assert_eq!(
        row.first_unread_message_id_hex.as_deref(),
        Some("made-admin")
    );

    let read = store
        .mark_timeline_message_read(LOCAL, GROUP, "made-admin", &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(read.unread_count, 0);
    assert_eq!(read.last_read_message_id_hex.as_deref(), Some("made-admin"));
}

/// Membership and admin changes in a group chat are chat-list activity: they
/// become the preview, move activity, and count unread when another member
/// sent them. Other system types, and any system row in a direct chat, change
/// nothing. A payload naming the local account is never a mention.
#[test]
fn group_system_activity_follows_type_sender_and_conversation_kind() {
    let signaling = [
        GROUP_SYSTEM_TYPE_MEMBER_ADDED,
        GROUP_SYSTEM_TYPE_MEMBER_REMOVED,
        GROUP_SYSTEM_TYPE_MEMBER_LEFT,
        GROUP_SYSTEM_TYPE_ADMIN_ADDED,
        GROUP_SYSTEM_TYPE_ADMIN_REMOVED,
    ]
    .map(|system_type| (system_type, REMOTE, system_type, None, false, true, 1));
    let admin = GROUP_SYSTEM_TYPE_ADMIN_ADDED;
    let renamed = GROUP_SYSTEM_TYPE_GROUP_RENAMED;
    // (id, sender, system type, payload subject, direct chat, signals, unread)
    let cases = signaling.into_iter().chain([
        ("own-admin", LOCAL, admin, None, false, true, 0),
        ("names-me", REMOTE, admin, Some(LOCAL), false, true, 1),
        ("renamed", REMOTE, renamed, None, false, false, 0),
        ("direct-admin", REMOTE, admin, None, true, false, 0),
    ]);
    for (id, sender, system_type, subject, direct, signals, unread) in cases {
        let mut saved = group();
        if direct {
            saved.profile_name.clear();
            saved.member_count = Some(2);
        }
        let store = setup_store_with_group(saved).app_storage();
        store
            .record_app_event(&chat("old", REMOTE, 10, "existing preview"))
            .unwrap();
        store
            .initialize_chat_read_state(LOCAL, GROUP, &mentions_local)
            .unwrap();
        let before = store
            .refresh_chat_list_row(LOCAL, GROUP, &mentions_local)
            .unwrap()
            .expect("chat row");

        let system_at = unix_now_seconds() + 1;
        let data = subject.map_or(String::new(), |subject| {
            format!(r#","data":{{"subject":"{subject}"}}"#)
        });
        let payload = format!(r#"{{"v":1,"system_type":"{system_type}","text":"Changed"{data}}}"#);
        store
            .record_app_event(&group_system(id, sender, system_at, system_type, &payload))
            .unwrap();
        let row = store
            .refresh_chat_list_row(LOCAL, GROUP, &mentions_local)
            .unwrap()
            .expect("chat row");

        let preview = row.last_message.as_ref().map(|m| m.message_id_hex.as_str());
        if signals {
            assert_eq!(preview, Some(id));
            assert_eq!(row.activity_sort_at, system_at, "{id}");
        } else {
            assert_eq!(preview, Some("old"), "{id}");
            assert_eq!(row.activity_sort_at, before.activity_sort_at, "{id}");
        }
        assert_eq!(row.unread_count, unread, "{id}");
        assert_eq!(row.unread_mention_count, 0, "{id}");
        assert_eq!(
            row.conversation_kind == ChatConversationKind::Direct,
            direct
        );
    }
}

#[test]
fn invalidated_group_activity_is_removed_from_preview_and_unread() {
    let store = setup_store().app_storage();
    store
        .record_app_event(&chat("old", REMOTE, 10, "existing preview"))
        .unwrap();
    store
        .initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();
    store
        .record_app_event(&group_system(
            "rolled-back-role",
            REMOTE,
            unix_now_seconds() + 1,
            GROUP_SYSTEM_TYPE_ADMIN_ADDED,
            r#"{"v":1,"system_type":"admin_added","text":"Admin added"}"#,
        ))
        .unwrap();
    let signaled = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(signaled.unread_count, 1);
    assert_eq!(
        signaled.last_message.expect("role preview").message_id_hex,
        "rolled-back-role"
    );

    store
        .invalidate_app_event_by_message_id(GROUP, "rolled-back-role", "LosingBranch")
        .unwrap();
    let reconciled = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(reconciled.unread_count, 0);
    assert_eq!(
        reconciled
            .last_message
            .expect("restored preview")
            .message_id_hex,
        "old"
    );
}

#[test]
fn secure_prune_refreshes_unread_count_mentions_and_first_message() {
    let store = setup_store().app_storage();
    let mentions = |plaintext: &str, _tags: &[Vec<String>]| plaintext.contains("@local");
    store
        .initialize_chat_read_state(LOCAL, GROUP, &mentions)
        .unwrap();
    store
        .record_app_event(&chat("pruned-unread", REMOTE, 10, "hello @local"))
        .unwrap();
    store
        .record_app_event(&chat("surviving-unread", REMOTE, 20, "hello"))
        .unwrap();
    let before = store
        .refresh_chat_list_row(LOCAL, GROUP, &mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(before.unread_count, 2);
    assert_eq!(before.unread_mention_count, 1);
    assert_eq!(
        before.first_unread_message_id_hex.as_deref(),
        Some("pruned-unread")
    );

    store
        .secure_prune_app_events_before(GROUP, 15, LOCAL, &mentions)
        .unwrap();

    let after = store.chat_list_row(GROUP).unwrap().expect("chat row");
    assert_eq!(after.unread_count, 1);
    assert_eq!(after.unread_mention_count, 0);
    assert_eq!(
        after.first_unread_message_id_hex.as_deref(),
        Some("surviving-unread")
    );
}

#[test]
fn secure_prune_preserves_a_newer_group_system_preview() {
    let store = setup_store().app_storage();
    store
        .initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();
    store
        .record_app_event(&chat("expiring-chat", REMOTE, 10, "old chat"))
        .unwrap();
    store
        .record_app_event(&group_system(
            "retained-role-change",
            REMOTE,
            20,
            GROUP_SYSTEM_TYPE_ADMIN_ADDED,
            r#"{"v":1,"system_type":"admin_added","text":"Admin added"}"#,
        ))
        .unwrap();

    let before = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(
        before.last_message.expect("system preview").message_id_hex,
        "retained-role-change"
    );
    assert_eq!(before.unread_count, 2);

    store
        .secure_prune_app_events_before(GROUP, 15, LOCAL, &no_mentions)
        .unwrap();

    let after = store.chat_list_row(GROUP).unwrap().expect("chat row");
    let preview = after.last_message.expect("retained system preview");
    assert_eq!(preview.message_id_hex, "retained-role-change");
    assert_eq!(preview.kind, MARMOT_APP_EVENT_KIND_GROUP_SYSTEM);
    assert_eq!(after.unread_count, 1);
    assert_eq!(
        after.first_unread_message_id_hex.as_deref(),
        Some("retained-role-change")
    );
}

#[test]
fn secure_prune_retains_pruned_group_system_activity_as_the_sort_anchor() {
    let store = setup_store();
    let app = store.app_storage();
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "UPDATE account_groups SET conversation_created_at = 5 WHERE group_id_hex = ?1",
            params![GROUP],
        )
        .unwrap();
    }
    app.initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();
    app.record_app_event(&chat("older-chat", REMOTE, 100, "older activity"))
        .unwrap();
    app.record_app_event(&group_system(
        "pruned-role-change",
        REMOTE,
        200,
        GROUP_SYSTEM_TYPE_ADMIN_ADDED,
        r#"{"v":1,"system_type":"admin_added","text":"Admin added"}"#,
    ))
    .unwrap();

    let before = app
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(before.activity_sort_at, 200);
    assert_eq!(
        before.last_message.expect("system preview").message_id_hex,
        "pruned-role-change"
    );

    app.secure_prune_app_events_before(GROUP, 201, LOCAL, &no_mentions)
        .unwrap();

    let after = app.chat_list_row(GROUP).unwrap().expect("chat row");
    assert!(after.last_message.is_none());
    assert_eq!(after.activity_sort_at, 200);
    let retained_activity_sort_at = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT retained_activity_sort_at FROM chat_activity_anchors WHERE group_id_hex = ?1",
            params![GROUP],
            |row| row.get::<_, i64>(0),
        )
        .unwrap();
    assert_eq!(retained_activity_sort_at, 200);

    app.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();
    assert_eq!(
        app.chat_list_row(GROUP)
            .unwrap()
            .expect("rebuilt chat row")
            .activity_sort_at,
        200
    );

    // The anchor lives outside the chat list, so a row rebuilt from nothing
    // with the chat-list cache still takes the pruned chat's place.
    store
        .lock()
        .unwrap()
        .execute("DELETE FROM chat_list_rows", [])
        .unwrap();
    install_after_a_chat_list_version_change(&store, &no_mentions);
    assert_eq!(
        app.chat_list_row(GROUP)
            .unwrap()
            .expect("chat row rebuilt from nothing")
            .activity_sort_at,
        200
    );
}

#[test]
fn invalidated_kind9_tombstones_do_not_count_as_unread() {
    // Repro for #418: a group exchanges chat plus a group-system commit; fork
    // recovery later invalidates some received kind:9 rows (losing branch). The
    // invalidated rows are kept as "did not reach the group" tombstones, not
    // markable chat rows, so the read pointer can never advance past them. They
    // must not keep `unread_count` pinned above zero.
    let store = setup_store().app_storage();
    store
        .initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();

    // A visible received chat the client will actually read.
    store
        .record_app_event(&chat("visible", REMOTE, 10, "real message"))
        .unwrap();
    // Three received chats that will be invalidated as a losing branch. Their
    // sender-claimed timeline_at sits after the visible message, so they sort
    // after any read marker the client can set.
    for id in ["phantom1", "phantom2", "phantom3"] {
        store
            .record_app_event(&chat(id, REMOTE, 11, "losing branch"))
            .unwrap();
    }

    // Before invalidation: all four received chats are unread.
    assert_eq!(
        store
            .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
            .unwrap()
            .expect("chat row")
            .unread_count,
        4
    );

    // Convergence invalidates the losing-branch rows (kept as tombstones).
    for id in ["phantom1", "phantom2", "phantom3"] {
        store
            .invalidate_app_event_by_message_id(GROUP, id, "LosingBranch")
            .unwrap();
    }

    // The client reads the only visible chat row.
    store
        .mark_timeline_message_read(LOCAL, GROUP, "visible", &no_mentions)
        .unwrap();

    let row = store
        .chat_list_rows(crate::ChatListQuery::default())
        .unwrap()
        .pop()
        .expect("chat row");

    // Invalidated tombstones are not markable chat rows; they must not pin the
    // counter. Previously this stayed at 3.
    assert_eq!(row.unread_count, 0);
    assert_eq!(row.first_unread_message_id_hex, None);
    assert_eq!(row.last_read_message_id_hex.as_deref(), Some("visible"));
}

#[test]
fn own_kind9_send_clears_existing_unread_without_counting_as_unread() {
    let store = setup_store().app_storage();
    store
        .initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();
    store
        .record_app_event(&chat("remote", REMOTE, 10, "unread"))
        .unwrap();
    assert_eq!(
        store
            .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
            .unwrap()
            .expect("chat row")
            .unread_count,
        1
    );

    store
        .record_app_event(&chat("own", LOCAL, 11, "my reply"))
        .unwrap();
    // The own send adds nothing: only the remote message is still unread.
    assert_eq!(
        store
            .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
            .unwrap()
            .expect("chat row")
            .unread_count,
        1
    );
    store
        .mark_timeline_message_read(LOCAL, GROUP, "own", &no_mentions)
        .unwrap();
    let row = store
        .chat_list_rows(crate::ChatListQuery::default())
        .unwrap()
        .pop()
        .expect("chat row");

    assert_eq!(row.unread_count, 0);
    assert_eq!(row.last_read_message_id_hex.as_deref(), Some("own"));
    assert_eq!(row.last_message.as_ref().unwrap().message_id_hex, "own");
}

#[test]
fn chat_list_preview_skips_invalidated_kind9_tombstone() {
    // Repro for #444: a visible delivered chat is followed by an invalidated
    // kind:9 row (losing branch) whose sender-claimed timeline_at sorts after
    // the visible message. The invalidated tombstone must not become the
    // chat-list preview/sort anchor; the latest *delivered* visible message
    // wins. This mirrors the invalidation_status filter already applied to
    // unread-count queries in #443.
    let store = setup_store();
    let app = store.app_storage();

    // Pin conversation creation below the message timestamps so the activity
    // anchor is driven by the kind-9 rows (not the wall-clock creation default),
    // making the phantom-vs-fallback distinction observable.
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "UPDATE account_groups SET conversation_created_at = 5 WHERE group_id_hex = ?1",
            params![GROUP],
        )
        .unwrap();
    }

    // Visible delivered chat.
    app.record_app_event(&chat("visible", REMOTE, 10, "real message"))
        .unwrap();
    // Losing-branch chat that arrives "later" by sender-claimed time.
    app.record_app_event(&chat("phantom", REMOTE, 11, "losing branch"))
        .unwrap();

    // Before invalidation the latest row wins, as usual.
    let row = app
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    let last_message = row.last_message.expect("last message");
    assert_eq!(last_message.message_id_hex, "phantom");
    // The losing branch also pinned the activity anchor to its claimed time.
    assert_eq!(row.activity_sort_at, 11);

    // Convergence invalidates the losing-branch row (kept as a tombstone).
    app.invalidate_app_event_by_message_id(GROUP, "phantom", "LosingBranch")
        .unwrap();

    // Preview and sort anchor must fall back to the visible delivered message,
    // not the invalidated tombstone. The MAX-preserve upsert must not conflate
    // a convergence tombstone with a pruned message: the phantom anchor is
    // lowered rather than staying permanently pinned at 11.
    let row = app
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    let last_message = row.last_message.expect("last message");
    assert_eq!(last_message.message_id_hex, "visible");
    assert_eq!(last_message.plaintext, "real message");
    assert_eq!(last_message.timeline_at, 10);
    assert_eq!(row.activity_sort_at, 10);

    // The cached projection read path agrees with the refresh path.
    let cached = app
        .chat_list_rows(crate::ChatListQuery::default())
        .unwrap()
        .pop()
        .expect("chat row");
    assert_eq!(
        cached.last_message.as_ref().unwrap().message_id_hex,
        "visible"
    );
    assert_eq!(cached.activity_sort_at, 10);

    // And the completeness check considers the projection up to date, so a
    // subsequent ensure pass is a no-op rather than perpetually rebuilding.
    app.ensure_chat_list_rows(LOCAL, &no_mentions).unwrap();
    let after_ensure = app
        .chat_list_rows(crate::ChatListQuery::default())
        .unwrap()
        .pop()
        .expect("chat row");
    assert_eq!(
        after_ensure.last_message.as_ref().unwrap().message_id_hex,
        "visible"
    );
    assert_eq!(after_ensure.activity_sort_at, 10);
}

#[test]
fn chat_list_preview_is_empty_when_only_invalidated_kind9_exists() {
    // When every kind:9 row in a group is an invalidated tombstone, the
    // chat-list preview must be absent rather than anchored on a losing-branch
    // message.
    let store = setup_store().app_storage();
    store
        .record_app_event(&chat("phantom", REMOTE, 11, "losing branch"))
        .unwrap();
    store
        .invalidate_app_event_by_message_id(GROUP, "phantom", "LosingBranch")
        .unwrap();

    let row = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(row.last_message, None);
}

/// An unread message mentions the local account through a p-tag or inline
/// text; a p-tag for another account is no mention, and the account's own
/// message is neither unread nor a mention.
#[test]
fn unread_mentions_follow_tags_inline_text_and_sender() {
    let inline = format!("yo {LOCAL} around?");
    let to_self = format!("note to self {LOCAL}");
    // (case, sender, plaintext, p-tag, (unread, mentions, has mention))
    for (case, sender, plaintext, p_tag, expected) in [
        ("p-tag", REMOTE, "hey there", Some(LOCAL), (1, 1, true)),
        ("inline", REMOTE, inline.as_str(), None, (1, 1, true)),
        (
            "other account",
            REMOTE,
            "no inline mention here",
            Some(REMOTE),
            (1, 0, false),
        ),
        (
            "self sent",
            LOCAL,
            to_self.as_str(),
            Some(LOCAL),
            (0, 0, false),
        ),
    ] {
        let store = setup_store().app_storage();
        store
            .initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
            .unwrap();
        let tags = p_tag
            .map(|account| vec![vec!["p".to_owned(), account.to_owned()]])
            .unwrap_or_default();
        store
            .record_app_event(&chat_with_tags("ping", sender, 10, plaintext, tags))
            .unwrap();

        let row = store
            .refresh_chat_list_row(LOCAL, GROUP, &mentions_local)
            .unwrap()
            .expect("chat row");
        assert_eq!(
            (
                row.unread_count,
                row.unread_mention_count,
                row.has_unread_mention
            ),
            expected,
            "{case}"
        );
    }
}

#[test]
fn folder_mentions_skip_non_candidate_unread_history() {
    let store = setup_store();
    let app = store.app_storage();
    app.initialize_chat_read_state(LOCAL, GROUP, &mentions_local)
        .unwrap();

    let read_steps = || {
        let conn = store.lock().unwrap();
        let mut stmt = conn
            .prepare(SqliteAppStorage::FOLDER_UNREAD_MENTIONS_SQL)
            .unwrap();
        let mut rows = stmt.query([]).unwrap();
        assert!(rows.next().unwrap().is_none());
        drop(rows);
        stmt.get_status(rusqlite::StatementStatus::VmStep)
    };

    let add_ordinary = |range: std::ops::Range<u64>| {
        let count = range.end;
        for n in range {
            app.record_app_event(&chat(&format!("ordinary-{n}"), REMOTE, n + 1, "hello"))
                .unwrap();
        }
        let row = app
            .refresh_chat_list_row(LOCAL, GROUP, &mentions_local)
            .unwrap()
            .unwrap();
        assert_eq!(row.unread_count, count);
        assert_eq!(row.unread_mention_count, 0);
    };

    add_ordinary(0..1);
    let baseline = read_steps();
    add_ordinary(1..128);
    assert_eq!(read_steps(), baseline);
}

#[test]
fn folder_mentions_use_original_typed_tags_and_unread_membership() {
    let store = setup_store().app_storage();
    let typed = |tags: &[Vec<String>]| {
        tags.iter().any(|tag| {
            tag.first().map(String::as_str) == Some("p")
                && tag.get(1).map(String::as_str) == Some(LOCAL)
        })
    };
    let tags = |key: &str| vec![vec!["p".to_owned(), key.to_owned()]];
    store
        .initialize_chat_read_state(LOCAL, GROUP, &mentions_local)
        .unwrap();
    for event in [
        chat("plain", REMOTE, 10, LOCAL),
        chat_with_tags("other", REMOTE, 20, "other recipient", tags(REMOTE)),
        chat_with_tags("own", LOCAL, 30, "self send", tags(LOCAL)),
    ] {
        store.record_app_event(&event).unwrap();
    }
    let row = store
        .refresh_chat_list_row(LOCAL, GROUP, &mentions_local)
        .unwrap()
        .unwrap();
    assert_eq!(row.unread_mention_count, 1);
    assert!(store.folder_unread_mentions(typed).unwrap().is_empty());

    store
        .record_app_event(&chat_with_tags("typed", REMOTE, 40, "hello", tags(LOCAL)))
        .unwrap();
    store
        .record_app_event(&chat("newer", REMOTE, 50, LOCAL))
        .unwrap();
    store
        .refresh_chat_list_row(LOCAL, GROUP, &mentions_local)
        .unwrap();
    assert_eq!(
        store.folder_unread_mentions(typed).unwrap(),
        vec![GROUP.to_owned()]
    );
    let row = store
        .mark_timeline_message_read(LOCAL, GROUP, "typed", &mentions_local)
        .unwrap()
        .unwrap();
    assert_eq!(row.unread_mention_count, 1);
    assert!(store.folder_unread_mentions(typed).unwrap().is_empty());
}

#[test]
fn folder_pending_sends_ignore_newer_previews_and_settled_sends() {
    let store = setup_store().app_storage();
    let mut pending = chat("pending", LOCAL, 10, "optimistic send");
    pending.source_message_id_hex = None;
    store.record_app_event(&pending).unwrap();
    store
        .record_app_event(&chat("newer", REMOTE, 20, "incoming"))
        .unwrap();
    let row = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .unwrap();
    assert_eq!(row.last_message.unwrap().message_id_hex, "newer");
    assert_eq!(
        store.folder_pending_sends().unwrap(),
        vec![GROUP.to_owned()]
    );

    store
        .invalidate_app_event_by_message_id(GROUP, "pending", "local_publish_failed")
        .unwrap();
    assert!(store.folder_pending_sends().unwrap().is_empty());

    let mut retry = chat("retry", LOCAL, 30, "retry");
    retry.source_message_id_hex = None;
    store.record_app_event(&retry).unwrap();
    assert_eq!(
        store.folder_pending_sends().unwrap(),
        vec![GROUP.to_owned()]
    );
    retry.source_message_id_hex = Some("source-retry".to_owned());
    store.record_app_event(&retry).unwrap();
    assert!(store.folder_pending_sends().unwrap().is_empty());
}

#[test]
fn folder_pending_tracks_submission_handoff() {
    let store = setup_store();
    let app = store.app_storage();
    let mut event = chat("custom", LOCAL, 10, "custom send");
    event.kind = 30042;
    event.source_message_id_hex = None;
    app.insert_local_submission(&crate::LocalSubmission {
        group_id_hex: GROUP.to_owned(),
        client_token: "token".to_owned(),
        message_id_hex: event.message_id_hex.clone(),
        request_hash: vec![0; 32],
        payload_hash: vec![1; 32],
        payload: Some(vec![1]),
        request_json: Some("{}".to_owned()),
        state: 0,
        outcome_json: None,
        media_upload_receipt_json: None,
    })
    .unwrap();
    app.record_app_event(&event).unwrap();
    assert_eq!(app.folder_pending_sends().unwrap(), vec![GROUP.to_owned()]);

    SqliteAppStorage::accept_local_submission_tx(
        &store.lock().unwrap(),
        GROUP,
        "app_event_id",
        &event.message_id_hex.into(),
    )
    .unwrap();
    assert_eq!(app.folder_pending_sends().unwrap(), vec![GROUP.to_owned()]);

    app.refuse_local_submission(GROUP, "token").unwrap();
    assert!(app.folder_pending_sends().unwrap().is_empty());
}

#[test]
fn folder_pending_tracks_folded_edits() {
    let store = setup_store();
    let app = store.app_storage();
    app.record_app_event(&chat("original", LOCAL, 10, "original"))
        .unwrap();
    let mut edit = chat_with_tags(
        "edit",
        LOCAL,
        20,
        "revised",
        vec![vec![EVENT_REF_TAG.to_owned(), "original".to_owned()]],
    );
    edit.kind = cgka_traits::app_event::MARMOT_APP_EVENT_KIND_EDIT;
    edit.source_message_id_hex = None;
    app.insert_local_submission(&crate::LocalSubmission {
        group_id_hex: GROUP.to_owned(),
        client_token: "edit".to_owned(),
        message_id_hex: edit.message_id_hex.clone(),
        request_hash: vec![0; 32],
        payload_hash: vec![1; 32],
        payload: Some(vec![1]),
        request_json: Some("{}".to_owned()),
        state: 0,
        outcome_json: None,
        media_upload_receipt_json: None,
    })
    .unwrap();
    app.record_app_event(&edit).unwrap();
    assert!(app.timeline_message(GROUP, "edit").unwrap().is_none());
    assert_eq!(app.folder_pending_sends().unwrap(), vec![GROUP.to_owned()]);

    SqliteAppStorage::accept_local_submission_tx(
        &store.lock().unwrap(),
        GROUP,
        "app_event_id",
        &edit.message_id_hex.clone().into(),
    )
    .unwrap();
    assert_eq!(app.folder_pending_sends().unwrap(), vec![GROUP.to_owned()]);

    edit.source_message_id_hex = Some("source-edit".to_owned());
    app.record_app_event(&edit).unwrap();
    assert!(app.folder_pending_sends().unwrap().is_empty());
}

/// A thread message moves the chat like kind 9: preview, activity order,
/// unread and mention counts. A kind-1111 event without a parent does not.
#[test]
fn thread_messages_are_chat_activity() {
    let thread_event = |id: &str, at: u64, tags: &[&[&str]]| {
        let tags = tags
            .iter()
            .map(|tag| tag.iter().map(|value| (*value).to_owned()).collect())
            .collect();
        StoredAppEvent {
            kind: cgka_traits::NIP22_COMMENT_KIND,
            ..chat_with_tags(id, REMOTE, at, id, tags)
        }
    };
    let store = setup_store().app_storage();
    store
        .initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();
    // Activity sorts by the later of message time and conversation creation.
    let at = crate::unix_now_seconds() + 1_000;
    store
        .record_app_event(&chat("root", REMOTE, at, "root"))
        .unwrap();
    store
        .record_app_event(&thread_event(
            "no-parent",
            at + 1,
            &[&["E", "root"], &["K", "9"]],
        ))
        .unwrap();
    let summary = |store: &SqliteAppStorage| {
        let row = store
            .refresh_chat_list_row(LOCAL, GROUP, &mentions_local)
            .unwrap()
            .expect("chat row");
        (
            row.last_message.map(|message| message.message_id_hex),
            row.activity_sort_at,
            row.unread_count,
            row.unread_mention_count,
        )
    };
    assert_eq!(summary(&store), (Some("root".into()), at, 1, 0));

    store
        .record_app_event(&thread_event(
            "thread",
            at + 2,
            &[&["e", "root"], &["k", "9"], &["p", LOCAL]],
        ))
        .unwrap();
    assert_eq!(summary(&store), (Some("thread".into()), at + 2, 2, 1));

    // An agent's words in a thread under its own agent item are activity but
    // never unread, even with a mention. A comment under another author's
    // item, and one missing its root, root author or root kind, is unread.
    // The live refresh and a rebuild agree.
    let words = |id: &str, at: u64, root_author: Option<&str>, root: bool| {
        let mut tags: Vec<Vec<&str>> = vec![
            vec!["K", "1201"],
            vec!["e", "task"],
            vec!["k", "1201"],
            vec!["p", LOCAL],
        ];
        if let Some(author) = root_author {
            tags.push(vec!["P", author]);
        }
        if root {
            tags.push(vec!["E", "task"]);
        }
        let tags = tags.iter().map(Vec::as_slice).collect::<Vec<_>>();
        thread_event(id, at, &tags)
    };
    let arrive = |store: &SqliteAppStorage, event: StoredAppEvent| {
        store.record_app_event(&event).unwrap();
        let row = store
            .refresh_chat_list_row_for_messages(
                LOCAL,
                GROUP,
                std::slice::from_ref(&event.message_id_hex),
                &mentions_local,
            )
            .unwrap()
            .expect("chat row");
        (row.unread_count, row.unread_mention_count)
    };
    assert_eq!(
        arrive(&store, words("agent-words", at + 3, Some(REMOTE), true)),
        (2, 1)
    );
    // It is still the chat's latest activity.
    assert_eq!(summary(&store), (Some("agent-words".into()), at + 3, 2, 1));
    assert_eq!(
        arrive(
            &store,
            words("under-another", at + 4, Some("someone"), true)
        ),
        (3, 2)
    );
    assert_eq!(
        arrive(&store, words("rootless", at + 5, Some(REMOTE), false)),
        (4, 3)
    );
    assert_eq!(
        arrive(&store, words("no-root-author", at + 6, None, true)),
        (5, 4)
    );
    let no_root_kind = thread_event(
        "no-root-kind",
        at + 7,
        &[
            &["E", "task"],
            &["P", REMOTE],
            &["e", "task"],
            &["k", "1201"],
        ],
    );
    assert_eq!(arrive(&store, no_root_kind), (6, 4));
    store
        .set_chat_manually_unread(LOCAL, GROUP, false, &mentions_local)
        .unwrap();
    assert_eq!(summary(&store), (Some("no-root-kind".into()), at + 7, 6, 4));
}

#[test]
fn targeted_refresh_classifies_only_changed_unread_messages() {
    let store = setup_store().app_storage();
    store
        .initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();
    store
        .record_app_event(&chat("first", REMOTE, 10, "hello"))
        .unwrap();
    store
        .record_app_event(&chat("second", REMOTE, 20, "hello again"))
        .unwrap();

    let classifier_calls = std::cell::Cell::new(0usize);
    let classifier = |plaintext: &str, _tags: &[Vec<String>]| {
        classifier_calls.set(classifier_calls.get() + 1);
        plaintext.contains("@local")
    };
    store
        .refresh_chat_list_row(LOCAL, GROUP, &classifier)
        .unwrap();
    assert_eq!(classifier_calls.get(), 2);

    classifier_calls.set(0);
    store
        .record_app_event(&chat("third", REMOTE, 30, "hello @local"))
        .unwrap();
    let row = store
        .refresh_chat_list_row_for_messages(LOCAL, GROUP, &["third".to_owned()], &classifier)
        .unwrap()
        .expect("chat row");
    assert_eq!(classifier_calls.get(), 1);
    assert_eq!(row.unread_count, 3);
    assert_eq!(row.unread_mention_count, 1);
    assert_eq!(row.first_unread_message_id_hex.as_deref(), Some("first"));

    classifier_calls.set(0);
    store
        .invalidate_app_event_by_message_id(GROUP, "third", "LosingBranch")
        .unwrap();
    let row = store
        .refresh_chat_list_row_for_messages(LOCAL, GROUP, &["third".to_owned()], &classifier)
        .unwrap()
        .expect("chat row");
    assert_eq!(
        classifier_calls.get(),
        2,
        "timeline invalidation dirties rewritten siblings, so uncovered work must force a rebuild"
    );
    assert_eq!(row.unread_count, 2);
    assert_eq!(row.unread_mention_count, 0);
}

/// A targeted refresh drops a message that stops being unread, here because
/// its author deleted it, along with its mention.
#[test]
fn targeted_refresh_drops_a_deleted_unread_message() {
    let store = setup_store().app_storage();
    store
        .initialize_chat_read_state(LOCAL, GROUP, &mentions_local)
        .unwrap();
    store
        .record_app_event(&chat("kept", REMOTE, 10, "hello"))
        .unwrap();
    store
        .record_app_event(&chat("gone", REMOTE, 20, &format!("hi {LOCAL}")))
        .unwrap();
    let row = store
        .refresh_chat_list_row(LOCAL, GROUP, &mentions_local)
        .unwrap()
        .expect("chat row");
    assert_eq!((row.unread_count, row.unread_mention_count), (2, 1));

    let mut deletion = reaction("delete", REMOTE, "gone", 30);
    deletion.kind = 5;
    store.record_app_event(&deletion).unwrap();
    let row = store
        .refresh_chat_list_row_for_messages(
            LOCAL,
            GROUP,
            &["gone".to_owned(), "delete".to_owned()],
            &mentions_local,
        )
        .unwrap()
        .expect("chat row");
    assert_eq!((row.unread_count, row.unread_mention_count), (1, 0));
    assert_eq!(row.first_unread_message_id_hex.as_deref(), Some("kept"));
}

/// A targeted refresh reports a content change only when the preview keeps
/// its message, time and activity and its body changes.
#[test]
fn targeted_refresh_reports_a_content_change_only_for_the_preview_body() {
    let store = setup_store().app_storage();
    store
        .record_app_event(&chat("older", REMOTE, 1, "older"))
        .unwrap();
    store
        .record_app_event(&chat("latest", REMOTE, 2, "original"))
        .unwrap();
    store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap();
    let edit = |id: &str, target: &str, at| {
        let mut edit = chat_with_tags(
            id,
            REMOTE,
            at,
            "edited",
            vec![vec!["e".into(), target.into()]],
        );
        edit.kind = cgka_traits::app_event::MARMOT_APP_EVENT_KIND_EDIT;
        edit
    };
    let refresh = |ids: &[&str]| {
        let ids = ids.iter().map(|id| (*id).to_owned()).collect::<Vec<_>>();
        store
            .refresh_chat_list_row_for_messages_with_content_change(
                LOCAL,
                GROUP,
                &ids,
                &no_mentions,
            )
            .unwrap()
    };

    store
        .record_app_event(&edit("edit-older", "older", 3))
        .unwrap();
    assert!(
        !refresh(&["edit-older", "older"]).1,
        "an older message's edit"
    );
    store
        .record_app_event(&edit("edit-latest", "latest", 4))
        .unwrap();
    let (row, changed) = refresh(&["edit-latest", "latest"]);
    assert!(changed, "the preview's edit");
    assert_eq!(row.unwrap().last_message.unwrap().plaintext, "edited");
    store
        .record_app_event(&chat("newer", REMOTE, 5, "newer"))
        .unwrap();
    assert!(!refresh(&["newer"]).1, "a new message replaces the preview");
    let mut thread = chat("thread", REMOTE, 6, "in thread");
    thread.kind = cgka_traits::NIP22_COMMENT_KIND;
    thread.tags = vec![
        vec!["e".into(), "newer".into()],
        vec!["k".into(), "9".into()],
    ];
    store.record_app_event(&thread).unwrap();
    assert!(
        !refresh(&["thread"]).1,
        "a thread message replaces the preview"
    );
    store
        .record_app_event(&edit("edit-thread", "thread", 7))
        .unwrap();
    let (row, changed) = refresh(&["edit-thread", "thread"]);
    assert!(changed, "a thread message preview's edit");
    assert_eq!(row.unwrap().last_message.unwrap().plaintext, "edited");
}

#[test]
fn later_targeted_refresh_rebuilds_when_an_earlier_message_is_still_dirty() {
    let store = setup_store();
    let app = store.app_storage();
    app.initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();
    app.record_app_event(&chat("first", REMOTE, 10, "first"))
        .unwrap();
    app.refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap();

    // Model a process stop between this timeline commit and its targeted
    // chat-list refresh.
    app.record_app_event(&chat("second", REMOTE, 20, "second"))
        .unwrap();
    app.record_app_event(&chat("third", REMOTE, 30, "third"))
        .unwrap();
    let row = app
        .refresh_chat_list_row_for_messages(LOCAL, GROUP, &["third".to_owned()], &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(row.unread_count, 3);
    {
        let conn = store.lock().unwrap();
        let dirty_messages: i64 = conn
            .query_row(
                "SELECT count(*) FROM chat_list_unread_dirty_messages
                 WHERE group_id_hex = ?1",
                params![GROUP],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(dirty_messages, 0);
    }

    app.ensure_chat_list_rows(LOCAL, &no_mentions).unwrap();
    let row = app.chat_list_row(GROUP).unwrap().expect("chat row");
    assert_eq!(row.unread_count, 3);
    let conn = store.lock().unwrap();
    let dirty: i64 = conn
        .query_row(
            "SELECT count(*) FROM chat_list_unread_dirty_messages",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(dirty, 0);
}

#[test]
fn targeted_refresh_leaves_other_groups_dirty_work_untouched() {
    const OTHER_GROUP: &str = "22";
    let mut other_group = group();
    other_group.group_id_hex = OTHER_GROUP.to_owned();
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    app.save_account_projection_state(
        &StoredAccountState {
            label: "alice".to_owned(),
            groups: vec![group(), other_group],
            ..StoredAccountState::default()
        },
        256,
        MAX_FUTURE_SKEW_SECS,
    )
    .unwrap();
    app.initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();
    app.initialize_chat_read_state(LOCAL, OTHER_GROUP, &no_mentions)
        .unwrap();
    app.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();

    let mut missed = chat("missed", REMOTE, 10, "other group");
    missed.group_id_hex = OTHER_GROUP.to_owned();
    app.record_app_event(&missed).unwrap();
    app.record_app_event(&chat("current", REMOTE, 20, "current group"))
        .unwrap();
    let row = app
        .refresh_chat_list_row_for_messages(LOCAL, GROUP, &["current".to_owned()], &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(row.unread_count, 1);

    let other_group_dirty: i64 = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT count(*) FROM chat_list_unread_dirty_messages
             WHERE group_id_hex = ?1 AND message_id_hex = ?2",
            params![OTHER_GROUP, "missed"],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(other_group_dirty, 1);
}

#[test]
fn targeted_refresh_requires_per_group_membership_readiness_after_upgrade() {
    const SECOND_GROUP: &str = "22";
    let mut other_group = group();
    other_group.group_id_hex = SECOND_GROUP.to_owned();
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    app.save_account_projection_state(
        &StoredAccountState {
            label: "alice".to_owned(),
            groups: vec![group(), other_group],
            ..StoredAccountState::default()
        },
        256,
        MAX_FUTURE_SKEW_SECS,
    )
    .unwrap();
    app.initialize_chat_read_state(LOCAL, GROUP, &mentions_local)
        .unwrap();
    app.initialize_chat_read_state(LOCAL, SECOND_GROUP, &mentions_local)
        .unwrap();
    let mut historical = chat_with_tags(
        "h-old",
        REMOTE,
        10,
        "historical mention",
        vec![vec!["p".to_owned(), LOCAL.to_owned()]],
    );
    historical.group_id_hex = SECOND_GROUP.to_owned();
    app.record_app_event(&historical).unwrap();
    app.refresh_chat_list_row(LOCAL, SECOND_GROUP, &mentions_local)
        .unwrap();

    // Reproduce the post-migration state: old chat-list rows exist, but no
    // group has had its membership projection seeded yet.
    {
        let conn = store.lock().unwrap();
        conn.execute("DELETE FROM chat_list_unread_messages", [])
            .unwrap();
        conn.execute("DELETE FROM chat_list_unread_ready_groups", [])
            .unwrap();
    }

    app.record_app_event(&chat("g-new", REMOTE, 20, "new in first group"))
        .unwrap();
    app.refresh_chat_list_row_for_messages(LOCAL, GROUP, &["g-new".to_owned()], &mentions_local)
        .unwrap();

    let mut new_in_second = chat("h-new", REMOTE, 20, "new in second group");
    new_in_second.group_id_hex = SECOND_GROUP.to_owned();
    app.record_app_event(&new_in_second).unwrap();
    let row = app
        .refresh_chat_list_row_for_messages(
            LOCAL,
            SECOND_GROUP,
            &["h-new".to_owned()],
            &mentions_local,
        )
        .unwrap()
        .expect("second chat row");
    assert_eq!(row.unread_count, 2);
    assert_eq!(row.unread_mention_count, 1);
    assert_eq!(row.first_unread_message_id_hex.as_deref(), Some("h-old"));
}

#[test]
fn already_read_mention_does_not_count_as_unread_mention() {
    let store = setup_store().app_storage();
    // A mention arrives, then the client reads it: it is before the read marker
    // and must not contribute to the unread-mention count.
    store
        .record_app_event(&chat_with_tags(
            "read-mention",
            REMOTE,
            10,
            "mention before read",
            vec![vec!["p".to_owned(), LOCAL.to_owned()]],
        ))
        .unwrap();
    store
        .mark_timeline_message_read(LOCAL, GROUP, "read-mention", &mentions_local)
        .unwrap();
    // A later non-mention message keeps the conversation unread overall.
    store
        .record_app_event(&chat("after", REMOTE, 11, "plain follow-up"))
        .unwrap();

    let row = store
        .refresh_chat_list_row(LOCAL, GROUP, &mentions_local)
        .unwrap()
        .expect("chat row");

    assert_eq!(row.unread_count, 1);
    assert_eq!(row.unread_mention_count, 0);
    assert!(!row.has_unread_mention);
}

/// What an earlier chat-list version left in the database is rebuilt at the
/// next install. Stands in for any contract change, such as migration 0018,
/// which left `unread_mention_count` at 0 on an otherwise complete projection.
fn install_after_a_chat_list_version_change(
    store: &SqliteAccountStorage,
    classifier: &MentionClassifier<'_>,
) {
    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO cache_schema_versions (cache, version) VALUES ('chat_list', 1)
             ON CONFLICT(cache) DO UPDATE SET version = 1",
            [],
        )
        .unwrap();
    store
        .app_storage()
        .install_caches(&crate::app::caches::CacheRebuildContext {
            local_account_id_hex: LOCAL,
            mention_classifier: classifier,
        })
        .unwrap();
}

#[test]
fn a_chat_list_version_change_corrects_stale_unread_mention_count() {
    let store = setup_store();
    let app = store.app_storage();
    app.initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();
    app.record_app_event(&chat_with_tags(
        "ping",
        REMOTE,
        10,
        "mention",
        vec![vec!["p".to_owned(), LOCAL.to_owned()]],
    ))
    .unwrap();
    // Build the projection WITHOUT mention awareness (count stays 0), then
    // simulate the post-migration default explicitly.
    app.refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap();
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "UPDATE chat_list_rows SET unread_mention_count = 0 WHERE group_id_hex = ?1",
            params![GROUP],
        )
        .unwrap();
        let ready_groups: i64 = conn
            .query_row(
                "SELECT count(*) FROM chat_list_unread_ready_groups",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let dirty_messages: i64 = conn
            .query_row(
                "SELECT count(*) FROM chat_list_unread_dirty_messages",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(ready_groups, 1);
        assert_eq!(dirty_messages, 0);
    }

    install_after_a_chat_list_version_change(&store, &mentions_local);
    let row = app
        .chat_list_rows(crate::ChatListQuery::default())
        .unwrap()
        .pop()
        .expect("chat row");

    assert_eq!(row.unread_mention_count, 1);
    assert!(row.has_unread_mention);
}

#[test]
fn a_chat_list_version_change_reconciles_pre_group_system_projection() {
    let store = setup_store();
    let app = store.app_storage();
    app.record_app_event(&chat("old", REMOTE, 10, "before first open"))
        .unwrap();
    app.initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();

    let system_at = unix_now_seconds() + 1;
    app.record_app_event(&group_system(
        "role-change",
        REMOTE,
        system_at,
        GROUP_SYSTEM_TYPE_ADMIN_ADDED,
        r#"{"v":1,"system_type":"admin_added","text":"Admin added"}"#,
    ))
    .unwrap();
    let mut newest_chat = chat(
        "newest-chat",
        REMOTE,
        system_at + 1,
        "newer visible preview",
    );
    newest_chat.source_epoch = Some(system_at + 1);
    app.record_app_event(&newest_chat).unwrap();
    let current = app
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(current.unread_count, 2);
    assert_eq!(
        current.last_message.expect("latest preview").message_id_hex,
        "newest-chat"
    );

    // Simulate a version-1 row: its latest preview is structurally correct,
    // but it counted only the kind-9 message and silently omitted the older
    // kind-1210 role event.
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE chat_list_rows SET unread_count = 1 WHERE group_id_hex = ?1",
            params![GROUP],
        )
        .unwrap();

    install_after_a_chat_list_version_change(&store, &no_mentions);
    let reconciled = app.chat_list_row(GROUP).unwrap().expect("chat row");
    assert_eq!(reconciled.unread_count, 2);
    let installed: i64 = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT version FROM cache_schema_versions WHERE cache = 'chat_list'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(installed, crate::app::caches::CHAT_LIST.version);
}

#[test]
fn account_unread_total_reports_zero_while_base_rows_are_missing() {
    // The saved group has no chat row yet, so its base rows are missing: the
    // attention total is unavailable while the legacy total reads as zero.
    let store = setup_store();
    assert!(matches!(
        store.app_storage().account_attention_total(),
        Err(StorageError::NotFound)
    ));

    let total = store.app_storage().account_unread_total().unwrap();
    assert_eq!(total, AccountUnreadTotal::default());
    assert!(!total.has_unread());
}

#[test]
fn account_unread_total_aggregates_materialized_projection() {
    let store = setup_store().app_storage();
    // Establish a read baseline on existing history, then receive two new
    // remote kind-9 messages so they count as unread.
    store
        .record_app_event(&chat("old", REMOTE, 10, "before first open"))
        .unwrap();
    store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap();
    store
        .initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();
    store
        .record_app_event(&chat("new-1", REMOTE, 11, "after first open"))
        .unwrap();
    store
        .record_app_event(&chat("new-2", REMOTE, 12, "after first open"))
        .unwrap();

    let row = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(row.unread_count, 2);

    let total = store.account_unread_total().unwrap();
    assert_eq!(total.unread_count, 2);
    assert_eq!(total.unread_conversations, 1);
    assert!(total.has_unread());
}

/// Seed `GROUP` with one unread remote message and a materialized chat-list
/// row, returning the store. The single conversation has `unread_count == 1`.
fn setup_store_with_one_unread() -> SqliteAccountStorage {
    let store = setup_store();
    let app = store.app_storage();
    app.record_app_event(&chat("old", REMOTE, 10, "before first open"))
        .unwrap();
    app.refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap();
    app.initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();
    app.record_app_event(&chat("new", REMOTE, 11, "after first open"))
        .unwrap();
    let row = app
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(row.unread_count, 1);
    store
}

#[test]
fn chat_list_row_reports_a_self_leave_as_left() {
    let store = setup_store_with_one_unread().app_storage();

    store
        .set_group_self_membership(GROUP, SelfMembership::Left)
        .unwrap();
    let row = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");

    assert_eq!(row.self_membership, SelfMembership::Left);
}

/// Leaving and removal are terminal for the total and suppress the group's
/// unread; `member`, the default and the state after a re-add, counts it, since
/// uncertainty never suppresses.
#[test]
fn account_unread_total_follows_self_membership_through_leave_removal_and_rejoin() {
    let store = setup_store_with_one_unread().app_storage();
    let counted = |total: AccountUnreadTotal| {
        assert_eq!(total.unread_count, 1);
        assert_eq!(total.unread_conversations, 1);
    };
    counted(store.account_unread_total().unwrap());

    for (membership, counts) in [
        (SelfMembership::Member, true),
        (SelfMembership::Left, false),
        (SelfMembership::Member, true),
        (SelfMembership::Removed, false),
        (SelfMembership::Member, true),
    ] {
        store.set_group_self_membership(GROUP, membership).unwrap();
        let total = store.account_unread_total().unwrap();
        if counts {
            counted(total);
        } else {
            assert_eq!(total, AccountUnreadTotal::default(), "{membership:?}");
            assert!(!total.has_unread());
        }
    }
}

#[test]
fn account_unread_total_preserves_rows_without_account_group_row() {
    // A chat-list row with no matching account_groups row (LEFT JOIN edge) must
    // be preserved: COALESCE(self_membership, 'member') keeps unknown unread.
    // `chat_list_rows` normally cascades from `account_groups`, so drop the
    // parent with foreign keys off to leave a transient orphan projection row
    // and confirm the aggregate still counts it.
    let store = setup_store_with_one_unread();
    {
        let conn = store.lock().unwrap();
        conn.pragma_update(None, "foreign_keys", false).unwrap();
        conn.execute(
            "DELETE FROM account_groups WHERE group_id_hex = ?1",
            params![GROUP],
        )
        .unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
    }

    let total = store.app_storage().account_unread_total().unwrap();
    assert_eq!(total.unread_count, 1);
    assert_eq!(total.unread_conversations, 1);
}

fn chat_in(group_id_hex: &str, id: &str, sender: &str, at: u64, plaintext: &str) -> StoredAppEvent {
    let mut event = chat(id, sender, at, plaintext);
    event.group_id_hex = group_id_hex.to_owned();
    event
}

fn materialize_one_unread(store: &SqliteAppStorage, group_id_hex: &str) {
    store
        .record_app_event(&chat_in(
            group_id_hex,
            "old",
            REMOTE,
            10,
            "before first open",
        ))
        .unwrap();
    store
        .refresh_chat_list_row(LOCAL, group_id_hex, &no_mentions)
        .unwrap();
    store
        .initialize_chat_read_state(LOCAL, group_id_hex, &no_mentions)
        .unwrap();
    store
        .record_app_event(&chat_in(
            group_id_hex,
            "new",
            REMOTE,
            11,
            "after first open",
        ))
        .unwrap();
    let row = store
        .refresh_chat_list_row(LOCAL, group_id_hex, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(row.unread_count, 1);
}

fn put_disband_tombstone_for(store: &SqliteAccountStorage, group_id_hex: &str) {
    use cgka_traits::DisbandTombstone;
    use cgka_traits::storage::DisbandTombstoneStorage;
    use cgka_traits::types::{EpochId, MemberId};

    store
        .put_disband_tombstone(
            &GroupId::new(hex::decode(group_id_hex).expect("group id hex")),
            &DisbandTombstone {
                epoch: EpochId(1),
                actor: MemberId::new(vec![0xbb; 4]),
                origin_commit_id: None,
                commit_digest: [0; 32],
                local_was_committer_leaf: false,
                former_members: Vec::new(),
                announced: false,
            },
        )
        .unwrap();
}

#[test]
fn account_unread_total_does_not_double_count_unread_plus_manual() {
    let store = setup_store_with_one_unread().app_storage();
    store
        .set_chat_manually_unread(LOCAL, GROUP, true, &no_mentions)
        .unwrap();

    let total = store.account_unread_total().unwrap();
    assert_eq!(total.unread_count, 1);
    assert_eq!(total.unread_conversations, 1);
    assert_eq!(total.attention_only_conversations, 0);
}

#[test]
fn account_unread_total_suppresses_left_removed_and_disbanded_attention() {
    let store = setup_store_with_group(group());
    let app = store.app_storage();
    app.set_chat_manually_unread(LOCAL, GROUP, true, &no_mentions)
        .unwrap();
    assert_eq!(
        app.account_unread_total()
            .unwrap()
            .attention_only_conversations,
        1
    );

    app.set_group_self_membership(GROUP, SelfMembership::Left)
        .unwrap();
    assert_eq!(
        app.account_unread_total().unwrap(),
        AccountUnreadTotal::default()
    );

    app.set_group_self_membership(GROUP, SelfMembership::Member)
        .unwrap();
    app.set_group_self_membership(GROUP, SelfMembership::Removed)
        .unwrap();
    assert_eq!(
        app.account_unread_total().unwrap(),
        AccountUnreadTotal::default()
    );

    app.set_group_self_membership(GROUP, SelfMembership::Member)
        .unwrap();
    put_disband_tombstone_for(&store, GROUP);
    assert_eq!(
        app.account_unread_total().unwrap(),
        AccountUnreadTotal::default()
    );
}

#[test]
fn account_unread_total_sums_distinct_attention_only_rows() {
    let pending = StoredAccountGroup {
        group_id_hex: "22".to_owned(),
        pending_confirmation: true,
        ..group()
    };
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .save_account_projection_state(
            &StoredAccountState {
                label: "alice".to_owned(),
                groups: vec![group(), pending],
                ..StoredAccountState::default()
            },
            256,
            MAX_FUTURE_SKEW_SECS,
        )
        .unwrap();
    store.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();
    store
        .set_chat_manually_unread(LOCAL, GROUP, true, &no_mentions)
        .unwrap();

    let total = store.account_unread_total().unwrap();
    assert_eq!(total.unread_count, 0);
    assert_eq!(total.unread_conversations, 2);
    assert_eq!(total.attention_only_conversations, 2);
    assert!(total.has_unread());
}

#[test]
fn set_group_self_membership_survives_projection_resave() {
    // A routine projection re-save (profile/avatar metadata) must not clobber the
    // self_membership owned by the sync membership-change path.
    let store = setup_store_with_one_unread().app_storage();
    store
        .set_group_self_membership(GROUP, SelfMembership::Removed)
        .unwrap();
    assert_eq!(
        store.account_unread_total().unwrap(),
        AccountUnreadTotal::default()
    );

    let mut renamed = group();
    renamed.profile_name = "Renamed Lab".to_owned();
    store
        .save_account_projection_state(
            &StoredAccountState {
                label: "alice".to_owned(),
                groups: vec![renamed],
                ..StoredAccountState::default()
            },
            256,
            MAX_FUTURE_SKEW_SECS,
        )
        .unwrap();

    // Membership stays 'removed' across the re-save, so the total stays suppressed.
    let total = store.account_unread_total().unwrap();
    assert_eq!(total, AccountUnreadTotal::default());
    assert!(!total.has_unread());
}

#[test]
fn set_group_self_membership_propagates_backend_errors() {
    // mdk#573 review follow-up (blocking finding 2): the
    // `self_membership` projection write is the source of truth for the account
    // unread aggregate, so a backend failure must surface as an `Err` (the sync
    // / local-leave callers propagate it with `?`) instead of being swallowed.
    // Drop the table out from under the update to force a backend error.
    let store = setup_store_with_one_unread();
    {
        let conn = store.lock().unwrap();
        conn.pragma_update(None, "foreign_keys", false).unwrap();
        conn.execute_batch("DROP TABLE account_groups;").unwrap();
    }
    let result = store
        .app_storage()
        .set_group_self_membership(GROUP, SelfMembership::Removed);
    assert!(
        result.is_err(),
        "a failed self_membership projection write must return an error, not silently succeed"
    );
}

#[test]
fn chat_list_rows_report_the_durable_leave_request_at_read_time() {
    // A leave is durable in `cgka_leave_requests` from the moment the engine
    // mints the SelfRemove proposal, but `self_membership` stays `Member` until a
    // commit actually removes us. Between those two points — across a publish
    // failure or a cold launch — this read-time derivation is the only way the
    // chat list can tell that the user asked to leave.
    let store = setup_store();
    let app = store.app_storage();
    let group_id = GroupId::new(hex::decode(GROUP).unwrap());
    store
        .put_group(&sample_group(group_id.clone(), 3, 0))
        .unwrap();
    app.ensure_chat_list_rows(LOCAL, &no_mentions).unwrap();

    // No request yet: the field is absent, not defaulted to some sentinel.
    let row = app.chat_list_row(GROUP).unwrap().unwrap();
    assert_eq!(row.leave_requested_at_ms, None);
    assert_eq!(row.self_membership, SelfMembership::Member);

    store
        .put_leave_request(&LeaveRequest {
            group_id: group_id.clone(),
            requested_at_ms: 1_700_000_000_123,
            last_proposed_epoch: Some(EpochId(3)),
            blocked: None,
        })
        .unwrap();

    // Visible through both read paths without any projection rebuild, and while
    // membership is still `Member` — that is the whole point.
    let row = app.chat_list_row(GROUP).unwrap().unwrap();
    assert_eq!(row.leave_requested_at_ms, Some(1_700_000_000_123));
    assert_eq!(row.self_membership, SelfMembership::Member);
    let rows = app
        .chat_list_rows(ChatListQuery {
            include_archived: true,
        })
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].leave_requested_at_ms, Some(1_700_000_000_123));

    // Read-time derivation means a rebuild neither clears nor staleness-flags the
    // value: the projection has no column for it.
    app.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();
    assert_eq!(
        app.chat_list_row(GROUP)
            .unwrap()
            .unwrap()
            .leave_requested_at_ms,
        Some(1_700_000_000_123)
    );
    {
        let conn = store.lock().unwrap();
        assert!(
            chat_list_projection_complete_tx(&conn).unwrap(),
            "a pending leave request must not make the projection look stale"
        );
    }

    // The engine clears the request from paths that never touch the projection,
    // so the derived value has to disappear with it and not linger.
    store.clear_leave_request(&group_id).unwrap();
    assert_eq!(
        app.chat_list_row(GROUP)
            .unwrap()
            .unwrap()
            .leave_requested_at_ms,
        None
    );
}

fn three_groups() -> Vec<StoredAccountGroup> {
    vec![
        group(),
        StoredAccountGroup {
            group_id_hex: "22".to_owned(),
            profile_name: "Second".to_owned(),
            ..group()
        },
        StoredAccountGroup {
            group_id_hex: "33".to_owned(),
            profile_name: "Third".to_owned(),
            ..group()
        },
    ]
}

#[test]
fn pinned_chats_are_manual_first_and_survive_projection_rebuilds() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    app.save_account_projection_state(
        &StoredAccountState {
            label: "alice".to_owned(),
            groups: three_groups(),
            ..StoredAccountState::default()
        },
        256,
        MAX_FUTURE_SKEW_SECS,
    )
    .unwrap();
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "UPDATE account_groups
             SET conversation_created_at = CASE group_id_hex
                 WHEN '11' THEN 100
                 WHEN '22' THEN 300
                 WHEN '33' THEN 200
             END",
            [],
        )
        .unwrap();
    }
    app.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();
    let initial = app
        .chat_list_rows(ChatListQuery::default())
        .unwrap()
        .into_iter()
        .map(|row| row.group_id_hex)
        .collect::<Vec<_>>();
    assert_eq!(initial, vec!["22", "33", "11"]);

    assert_eq!(
        app.set_chat_pinned("11", true).unwrap().ordered_group_ids,
        vec!["11"]
    );
    assert_eq!(
        app.set_chat_pinned("33", true).unwrap().ordered_group_ids,
        vec!["33", "11"]
    );
    // Re-pinning is idempotent and does not move an existing pin.
    assert_eq!(
        app.set_chat_pinned("11", true).unwrap().ordered_group_ids,
        vec!["33", "11"]
    );
    assert_eq!(
        app.set_chat_pinned("11", false).unwrap().ordered_group_ids,
        vec!["33"]
    );
    // Re-unpinning is also idempotent.
    assert_eq!(
        app.set_chat_pinned("11", false).unwrap().ordered_group_ids,
        vec!["33"]
    );
    assert_eq!(
        app.set_chat_pinned("11", true).unwrap().ordered_group_ids,
        vec!["11", "33"]
    );

    let rows = app.chat_list_rows(ChatListQuery::default()).unwrap();
    assert_eq!(
        rows.iter()
            .map(|row| row.group_id_hex.as_str())
            .collect::<Vec<_>>(),
        vec!["11", "33", "22"]
    );
    assert_eq!(
        rows.iter()
            .map(|row| (row.pinned, row.pinned_position))
            .collect::<Vec<_>>(),
        vec![(true, Some(0)), (true, Some(1)), (false, None)]
    );

    app.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();
    assert_eq!(
        app.chat_list_rows(ChatListQuery::default())
            .unwrap()
            .into_iter()
            .filter(|row| row.pinned)
            .map(|row| row.group_id_hex)
            .collect::<Vec<_>>(),
        vec!["11", "33"]
    );

    assert_eq!(
        app.set_pinned_chat_order(&["33".to_owned(), "11".to_owned()])
            .unwrap()
            .ordered_group_ids,
        vec!["33", "11"]
    );
    app.record_app_event(&chat("newest", REMOTE, 1_000, "new activity"))
        .unwrap();
    app.refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap();
    assert_eq!(
        app.chat_list_rows(ChatListQuery::default())
            .unwrap()
            .into_iter()
            .map(|row| row.group_id_hex)
            .collect::<Vec<_>>(),
        vec!["33", "11", "22"]
    );
}

#[test]
fn pin_validation_and_unarchived_eligibility_are_explicit() {
    let mut groups = three_groups();
    groups[0].self_membership = SelfMembership::Left;
    groups[1].pending_confirmation = true;
    groups[2].self_membership = SelfMembership::Removed;
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .save_account_projection_state(
            &StoredAccountState {
                label: "alice".to_owned(),
                groups,
                ..StoredAccountState::default()
            },
            256,
            MAX_FUTURE_SKEW_SECS,
        )
        .unwrap();

    store.set_chat_pinned("11", true).unwrap();
    store.set_chat_pinned("22", true).unwrap();
    store.set_chat_pinned("33", true).unwrap();
    assert!(matches!(
        store.set_chat_pinned("missing", true),
        Err(ChatPinError::UnknownGroup(_))
    ));
    assert!(matches!(
        store.set_pinned_chat_order(&["33".to_owned(), "33".to_owned()]),
        Err(ChatPinError::InvalidOrder(_))
    ));
    assert!(matches!(
        store.set_pinned_chat_order(&["33".to_owned()]),
        Err(ChatPinError::InvalidOrder(_))
    ));
    assert!(matches!(
        store.set_pinned_chat_order(&["missing".to_owned()]),
        Err(ChatPinError::UnknownGroup(_))
    ));

    let mut archived_groups = three_groups();
    archived_groups[0].archived = true;
    store
        .save_account_projection_state(
            &StoredAccountState {
                label: "alice".to_owned(),
                groups: archived_groups,
                ..StoredAccountState::default()
            },
            256,
            MAX_FUTURE_SKEW_SECS,
        )
        .unwrap();
    assert!(matches!(
        store.set_chat_pinned("11", true),
        Err(ChatPinError::ArchivedChat)
    ));
}

#[test]
fn archiving_and_deleting_clear_pins_without_restoring_them() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    app.save_account_projection_state(
        &StoredAccountState {
            label: "alice".to_owned(),
            groups: three_groups(),
            ..StoredAccountState::default()
        },
        256,
        MAX_FUTURE_SKEW_SECS,
    )
    .unwrap();
    app.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();
    app.set_chat_pinned("11", true).unwrap();
    app.set_chat_pinned("33", true).unwrap();

    let mut archived_groups = three_groups();
    archived_groups[2].archived = true;
    app.save_account_projection_state(
        &StoredAccountState {
            label: "alice".to_owned(),
            groups: archived_groups,
            ..StoredAccountState::default()
        },
        256,
        MAX_FUTURE_SKEW_SECS,
    )
    .unwrap();
    let remaining = app.chat_list_row("11").unwrap().unwrap();
    assert!(remaining.pinned);
    assert_eq!(remaining.pinned_position, Some(0));
    let archived = app.chat_list_row("33").unwrap().unwrap();
    assert!(!archived.pinned);

    app.save_account_projection_state(
        &StoredAccountState {
            label: "alice".to_owned(),
            groups: three_groups(),
            ..StoredAccountState::default()
        },
        256,
        MAX_FUTURE_SKEW_SECS,
    )
    .unwrap();
    assert!(!app.chat_list_row("33").unwrap().unwrap().pinned);

    assert!(store.delete_local_group_data("11").unwrap().did_delete());
    let pin_count = {
        let conn = store.lock().unwrap();
        conn.query_row(
            "SELECT COUNT(*) FROM chat_pin_positions WHERE group_id_hex = '11'",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap()
    };
    assert_eq!(pin_count, 0);
}

#[test]
fn pinned_order_survives_encrypted_database_reopen() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("chat-pins.sqlite3");
    let key = SqlCipherKey::new("chat pin persistence key").unwrap();
    {
        let store = SqliteAccountStorage::open_encrypted(&path, &key)
            .unwrap()
            .app_storage();
        store
            .save_account_projection_state(
                &StoredAccountState {
                    label: "alice".to_owned(),
                    groups: three_groups(),
                    ..StoredAccountState::default()
                },
                256,
                MAX_FUTURE_SKEW_SECS,
            )
            .unwrap();
        store.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();
        store.set_chat_pinned("11", true).unwrap();
        store.set_chat_pinned("33", true).unwrap();
    }

    let reopened = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let pinned = reopened
        .app_storage()
        .chat_list_rows(ChatListQuery::default())
        .unwrap()
        .into_iter()
        .filter(|row| row.pinned)
        .map(|row| (row.group_id_hex, row.pinned_position))
        .collect::<Vec<_>>();
    assert_eq!(
        pinned,
        vec![("33".to_owned(), Some(0)), ("11".to_owned(), Some(1))]
    );
}

#[test]
fn account_attention_missing_base_rows_are_explicit_and_acceptance_reveals_retained_counts() {
    let mut pending = group();
    pending.pending_confirmation = true;
    let store = setup_store_with_group(pending.clone()).app_storage();
    assert!(matches!(
        store.account_attention_total(),
        Err(cgka_traits::storage::StorageError::NotFound)
    ));
    materialize_one_unread(&store, GROUP);
    let invite = store.account_attention_total().unwrap();
    assert!(invite.has_unread());
    assert_eq!(invite.unread_count, 0);
    assert_eq!(invite.unread_mention_count, 0);
    assert_eq!(invite.attention_only_conversations, 1);
    let raw = store.chat_list_row(GROUP).unwrap().unwrap();
    assert_eq!(raw.unread_count, 1);
    pending.pending_confirmation = false;
    store
        .save_account_projection_state(
            &StoredAccountState {
                label: "alice".into(),
                groups: vec![pending],
                ..Default::default()
            },
            256,
            MAX_FUTURE_SKEW_SECS,
        )
        .unwrap();
    let total = store.account_attention_total().unwrap();
    assert_eq!(total.unread_count, 1);
    assert_eq!(total.unread_conversations, 1);
    assert_eq!(total.attention_only_conversations, 0);
}

#[test]
fn accepted_edit_changes_selected_preview_without_activity_or_unread() {
    let store = setup_store().app_storage();
    let mentions = |body: &str, _: &[Vec<String>]| body.contains("@me");
    store
        .record_app_event(&chat("older", REMOTE, 1, "older"))
        .unwrap();
    store
        .record_app_event(&chat("latest", REMOTE, 2, "original"))
        .unwrap();
    let before = store
        .refresh_chat_list_row(LOCAL, GROUP, &mentions)
        .unwrap()
        .unwrap();
    let mut edit = chat_with_tags(
        "edit",
        REMOTE,
        3,
        "**edited @me**",
        vec![vec!["e".into(), "latest".into()]],
    );
    edit.kind = cgka_traits::app_event::MARMOT_APP_EVENT_KIND_EDIT;
    store.record_app_event(&edit).unwrap();
    let after = store
        .refresh_chat_list_row(LOCAL, GROUP, &mentions)
        .unwrap()
        .unwrap();
    let mut expected = before.clone();
    // Refresh bookkeeping is not the user-visible activity timestamp.
    expected.updated_at = after.updated_at;
    expected.last_message.as_mut().unwrap().plaintext = "**edited @me**".into();
    assert_eq!(after, expected, "only the effective preview body changes");
    edit.message_id_hex = "edit-older".into();
    edit.source_message_id_hex = Some("source-edit-older".into());
    edit.tags[0][1] = "older".into();
    store.record_app_event(&edit).unwrap();
    let mut older_edit_row = store
        .refresh_chat_list_row(LOCAL, GROUP, &mentions)
        .unwrap()
        .unwrap();
    older_edit_row.updated_at = after.updated_at;
    assert_eq!(older_edit_row, after);
}

#[test]
fn system_preview_carries_exact_subject_and_authenticated_provenance() {
    let store = setup_store().app_storage();
    let payload = r#"{"v":1,"system_type":"member_added","text":"Member added","data":{"actor":"bb","subject":"cc"}}"#;
    store
        .record_app_event(&group_system(
            "system-subject",
            REMOTE,
            50,
            GROUP_SYSTEM_TYPE_MEMBER_ADDED,
            payload,
        ))
        .unwrap();
    let row = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .unwrap();
    let preview = serde_json::to_value(row.last_message.unwrap()).unwrap();
    assert_eq!(
        preview["group_system"]["provenance"],
        "authenticated_group_state"
    );
    assert_eq!(preview["group_system"]["subject_account_id_hex"], "cc");
    let message = store
        .timeline_message(GROUP, "system-subject")
        .unwrap()
        .unwrap();
    let message = serde_json::to_value(message).unwrap();
    assert_eq!(message["group_system"], preview["group_system"]);
}

#[test]
fn system_preview_provenance_does_not_trust_member_claims_or_stale_payloads() {
    let store = setup_store();
    let app = store.app_storage();
    let payload = r#"{"v":1,"system_type":"member_added","text":"Member added","data":{"actor":"forged","subject":"victim"}}"#;
    let mut event = group_system("spoof", REMOTE, 50, GROUP_SYSTEM_TYPE_MEMBER_ADDED, payload);
    event.direction = "received".into();
    event.source_message_id_hex = Some("inner".into());
    event.origin_commit_id = None;
    app.record_app_event(&event).unwrap();
    let message = app.timeline_message(GROUP, "spoof").unwrap().unwrap();
    let system = message.group_system.unwrap();
    assert_eq!(
        system.provenance,
        crate::GroupSystemEventProvenance::MemberAuthored
    );
    assert!(system.actor_account_id_hex.is_none());
    assert!(system.subject_account_id_hex.is_none());
    // Existing activity selection may retain this assertion, but the preview
    // must carry the same explicit untrusted verdict as the timeline.
    let preview = app
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .unwrap()
        .last_message
        .unwrap();
    assert_eq!(preview.group_system.as_ref(), Some(&system));
    event.message_id_hex = "real".into();
    event.direction = "system".into();
    event.source_message_id_hex = None;
    event.origin_commit_id = Some("commit".into());
    app.record_app_event(&event).unwrap();
    app.refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap();
    store.lock().unwrap().execute("UPDATE chat_list_rows SET last_message_preview = replace(last_message_preview, 'victim', 'tampered') WHERE group_id_hex = ?1", [GROUP]).unwrap();
    let system = app
        .chat_list_row(GROUP)
        .unwrap()
        .unwrap()
        .last_message
        .unwrap()
        .group_system
        .unwrap();
    assert_eq!(
        system.provenance,
        crate::GroupSystemEventProvenance::MemberAuthored
    );
    assert!(system.subject_account_id_hex.is_none());
}

#[test]
fn system_preview_survives_restart_and_revalidation_with_exact_multisubject_selection() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("systems.db");
    let key = SqlCipherKey::new("system preview test key").unwrap();
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    store
        .app_storage()
        .save_account_projection_state(
            &StoredAccountState {
                label: "alice".into(),
                groups: vec![group()],
                ..Default::default()
            },
            256,
            MAX_FUTURE_SKEW_SECS,
        )
        .unwrap();
    for (i, kind) in [
        GROUP_SYSTEM_TYPE_MEMBER_ADDED,
        GROUP_SYSTEM_TYPE_MEMBER_REMOVED,
        GROUP_SYSTEM_TYPE_MEMBER_LEFT,
        GROUP_SYSTEM_TYPE_ADMIN_ADDED,
        GROUP_SYSTEM_TYPE_ADMIN_REMOVED,
    ]
    .into_iter()
    .enumerate()
    {
        for subject in ["cc", "dd"] {
            let payload = serde_json::json!({"v":1,"system_type":kind,"text":"changed","data":{"actor":REMOTE,"subject":subject}}).to_string();
            let id = format!("{i}-{subject}");
            let mut event = group_system(&id, REMOTE, 100 + i as u64, kind, &payload);
            event.origin_commit_id = Some("multi".into());
            store.app_storage().record_app_event(&event).unwrap();
            let row = store
                .app_storage()
                .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
                .unwrap()
                .unwrap();
            let preview = row.last_message.unwrap();
            assert_eq!(preview.message_id_hex, id);
            assert_eq!(
                preview
                    .group_system
                    .as_ref()
                    .unwrap()
                    .subject_account_id_hex
                    .as_deref(),
                Some(subject)
            );
            assert_eq!(
                preview.group_system,
                store
                    .app_storage()
                    .timeline_message(GROUP, &id)
                    .unwrap()
                    .unwrap()
                    .group_system
            );
        }
    }
    let before = store
        .app_storage()
        .chat_list_row(GROUP)
        .unwrap()
        .unwrap()
        .last_message
        .unwrap();
    drop(store);
    let store = SqliteAccountStorage::open_encrypted(&path, &key)
        .unwrap()
        .app_storage();
    assert_eq!(
        store
            .chat_list_row(GROUP)
            .unwrap()
            .unwrap()
            .last_message
            .unwrap(),
        before
    );
    store
        .invalidate_app_event_by_message_id(GROUP, "4-dd", "SupersededByBranchSelection")
        .unwrap();
    let after = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .unwrap()
        .last_message
        .unwrap();
    assert_eq!(after.message_id_hex, "4-cc");
    assert_eq!(
        after
            .group_system
            .unwrap()
            .subject_account_id_hex
            .as_deref(),
        Some("cc")
    );
    store
        .clear_branch_selection_withdrawal_by_origin_commit("multi")
        .unwrap();
    assert_eq!(
        store
            .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
            .unwrap()
            .unwrap()
            .last_message
            .unwrap(),
        before
    );
}

#[test]
fn authenticated_system_preview_without_commit_attribution_keeps_subject() {
    let store = setup_store().app_storage();
    let payload = r#"{"v":1,"system_type":"member_removed","text":"You were removed","data":{"subject":"aa"}}"#;
    let mut event = group_system(
        "self-removal-no-commit",
        "",
        70,
        GROUP_SYSTEM_TYPE_MEMBER_REMOVED,
        payload,
    );
    event.origin_commit_id = None;
    store.record_app_event(&event).unwrap();
    let preview = store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .unwrap()
        .last_message
        .unwrap();
    let system = preview.group_system.unwrap();
    assert_eq!(
        system.provenance,
        crate::GroupSystemEventProvenance::AuthenticatedGroupState
    );
    assert_eq!(system.subject_account_id_hex.as_deref(), Some(LOCAL));
    assert!(system.actor_account_id_hex.is_none());
    let row = store
        .timeline_message(GROUP, &preview.message_id_hex)
        .unwrap()
        .unwrap();
    assert_eq!(row.group_system.as_ref(), Some(&system));
    let captured = store
        .conversation_presentation_page(crate::TimelinePage {
            messages: vec![row],
            has_more_before: false,
            has_more_after: false,
        })
        .unwrap();
    assert_eq!(captured.authenticated_system_content(0), Some(payload));
    assert_eq!(
        captured.page().messages[0].group_system.as_ref(),
        Some(&system)
    );
}

fn sticker_tags() -> Vec<Vec<String>> {
    vec![vec![
        "sticker".to_owned(),
        format!("30031:{}:cats", "ab".repeat(32)),
        "wave".to_owned(),
        "11".repeat(32),
    ]]
}

fn latest_preview(store: &SqliteAppStorage) -> ChatListMessagePreview {
    store
        .chat_list_row(GROUP)
        .unwrap()
        .unwrap()
        .last_message
        .expect("last message")
}

fn assert_projection_complete(store: &SqliteAppStorage, why: &str) {
    let conn = store.lock().unwrap();
    assert!(chat_list_projection_complete_tx(&conn).unwrap(), "{why}");
}

/// Deletion keeps the raw tags for reversible withdrawal, but a deleted
/// preview must not expose them, and that masked state must read as complete
/// so ensure does not rebuild it forever.
#[test]
fn deleted_chat_preview_hides_retained_tags() {
    let store = setup_store().app_storage();
    let target = "02".repeat(32);
    store
        .record_app_event(&chat_with_tags(&target, REMOTE, 1, "", sticker_tags()))
        .unwrap();
    store.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();
    assert_eq!(latest_preview(&store).tags, sticker_tags());

    let mut deletion = reaction("author-delete", REMOTE, &target, 2);
    deletion.kind = 5;
    store.record_app_event(&deletion).unwrap();
    store.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();

    let preview = latest_preview(&store);
    assert!(preview.deleted);
    assert!(
        preview.tags.is_empty(),
        "deleted preview exposed {:?}",
        preview.tags
    );
    let retained: String = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT tags_json FROM message_timeline WHERE message_id_hex = ?1",
            params![target],
            |row| row.get(0),
        )
        .unwrap();
    assert_ne!(retained, "[]", "the timeline keeps tags for withdrawal");
    assert_projection_complete(&store, "a masked deleted preview is current");
}

/// Stale preview tags are drift and get rebuilt from the timeline: NULL is
/// the state migration 0141 leaves rows with a last message in, and a
/// non-null stale value is drift too.
#[test]
fn ensure_chat_list_rows_rebuilds_stale_last_message_tags() {
    for injected in [None, Some(r#"[["stale"]]"#)] {
        let store = setup_store().app_storage();
        store
            .record_app_event(&chat_with_tags("tagged", REMOTE, 10, "", sticker_tags()))
            .unwrap();
        store.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();
        assert_projection_complete(&store, "a fresh preview is current");

        store
            .lock()
            .unwrap()
            .execute(
                "UPDATE chat_list_rows SET last_message_tags_json = ?2 WHERE group_id_hex = ?1",
                params![GROUP, injected],
            )
            .unwrap();
        {
            let conn = store.lock().unwrap();
            assert!(
                !chat_list_projection_complete_tx(&conn).unwrap(),
                "{injected:?}"
            );
        }

        store.ensure_chat_list_rows(LOCAL, &no_mentions).unwrap();
        assert_eq!(latest_preview(&store).tags, sticker_tags(), "{injected:?}");
        assert_projection_complete(&store, "the rebuilt tags are current");
    }
}

/// Each kind of drift makes a versioned projection incomplete, and ensure
/// repairs it.
#[test]
fn ensure_chat_list_rows_repairs_each_kind_of_projection_drift() {
    for (drift, sql) in [
        ("missing row", "DELETE FROM chat_list_rows"),
        (
            "dirty unread message",
            "INSERT INTO chat_list_unread_dirty_messages VALUES ('11', 'latest')",
        ),
        (
            "unready unread membership",
            "DELETE FROM chat_list_unread_ready_groups",
        ),
        (
            "row without a group",
            "PRAGMA foreign_keys = OFF;
             INSERT INTO chat_list_rows(group_id_hex, updated_at) VALUES ('22', 0);
             PRAGMA foreign_keys = ON;",
        ),
        (
            "renamed group",
            "UPDATE account_groups SET profile_name = 'Renamed Lab'",
        ),
        (
            "manual unread",
            "UPDATE conversation_read_state SET manually_marked_unread = 1",
        ),
    ] {
        let store = setup_store().app_storage();
        store
            .record_app_event(&chat("latest", REMOTE, 10, "hello"))
            .unwrap();
        store
            .initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
            .unwrap();
        store.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();
        assert_projection_complete(&store, drift);

        store.lock().unwrap().execute_batch(sql).unwrap();
        {
            let conn = store.lock().unwrap();
            assert!(!chat_list_projection_complete_tx(&conn).unwrap(), "{drift}");
        }
        store.ensure_chat_list_rows(LOCAL, &no_mentions).unwrap();
        assert_projection_complete(&store, drift);
    }
}

/// Unread membership tolerates unreadable timeline tags; the chat-list
/// preview must too, instead of failing every rebuild of the account.
#[test]
fn unreadable_timeline_tags_preview_without_aborting_rebuild() {
    let store = setup_store().app_storage();
    store
        .record_app_event(&chat_with_tags("tagged", REMOTE, 10, "hi", sticker_tags()))
        .unwrap();
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE message_timeline SET tags_json = 'not json' WHERE message_id_hex = 'tagged'",
            [],
        )
        .unwrap();

    store.ensure_chat_list_rows(LOCAL, &no_mentions).unwrap();
    let preview = latest_preview(&store);
    assert_eq!(preview.plaintext, "hi");
    assert!(preview.tags.is_empty());
    assert_projection_complete(
        &store,
        "an unreadable tag list previews as empty, not as drift",
    );
}

#[test]
fn deletion_provenance_changes_refresh_chat_preview() {
    let store = setup_store().app_storage();
    let target = "01".repeat(32);
    store
        .record_app_event(&chat(&target, REMOTE, 1, "body"))
        .unwrap();
    store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap();
    let mut deletion = reaction("author-delete", REMOTE, &target, 2);
    deletion.kind = 5;
    store.record_app_event(&deletion).unwrap();
    store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap();
    assert_eq!(
        store
            .chat_list_row(GROUP)
            .unwrap()
            .unwrap()
            .last_message
            .unwrap()
            .deletion_source,
        crate::DeletionSource::Author
    );
    deletion.message_id_hex = "admin-delete".into();
    deletion.source_message_id_hex = Some("source-admin-delete".into());
    deletion.kind = 4891;
    deletion.recorded_at = 3;
    deletion.plaintext = r#"{"v":1,"action":"remove"}"#.into();
    store
        .record_app_event_with_source(
            &deletion,
            None,
            Some(cgka_traits::app_event::AppMessageAuthority {
                source_context: [42; 32],
                moderation_grant: true,
            }),
        )
        .unwrap();
    store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap();
    let preview = store
        .chat_list_row(GROUP)
        .unwrap()
        .unwrap()
        .last_message
        .unwrap();
    assert!(preview.deleted);
    assert!(preview.plaintext.is_empty());
    assert_eq!(preview.deletion_source, crate::DeletionSource::Admin);
}

// Retention scan rows keep a pinned 50 s source-epoch retention: a row
// recorded at `t` is due at `t + 50`.
fn record_expiring(
    app: &SqliteAppStorage,
    event: &StoredAppEvent,
) -> StorageResult<crate::TimelineProjectionUpdate> {
    app.record_app_event_with_retention(
        event,
        Some(AppMessageRetentionDecision::new(event.recorded_at, 50)),
    )
}

// mdk#2425: two received messages share the read marker's wall second; only
// the message-id tiebreak separates them, so a time-only sweep prunes the
// unread one. The scan must mirror the projection's cursor comparison.
#[test]
fn retention_scan_counts_same_second_message_above_marker_unread() {
    let app = setup_store().app_storage();
    app.initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();
    record_expiring(&app, &chat("aaa", REMOTE, 100, "marked read")).unwrap();
    record_expiring(&app, &chat("zzz", REMOTE, 100, "same second")).unwrap();
    app.mark_timeline_message_read(LOCAL, GROUP, "aaa", &no_mentions)
        .unwrap();

    let row = app.chat_list_row(GROUP).unwrap().unwrap();
    assert_eq!(row.unread_count, 1);
    let scan = app.retention_expiry_scan(LOCAL, GROUP, 200, 195).unwrap();
    assert!(scan.expired_unread);
    assert!(scan.expired_rows);

    app.mark_timeline_message_read(LOCAL, GROUP, "zzz", &no_mentions)
        .unwrap();
    let scan = app.retention_expiry_scan(LOCAL, GROUP, 200, 195).unwrap();
    assert!(!scan.expired_unread);
    assert!(scan.expired_rows, "read expired rows stay prunable");
}

// mdk#2425 (revised case): canonical order ranks by epoch before time, so a
// received message from a later epoch stays unread even when the sender's
// clock put its timeline_at at or before the read marker's.
#[test]
fn retention_scan_counts_later_epoch_message_behind_marker_time_unread() {
    let app = setup_store().app_storage();
    app.initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();
    let mut marker_message = chat("message-7", REMOTE, 200, "epoch seven");
    marker_message.source_epoch = Some(7);
    record_expiring(&app, &marker_message).unwrap();
    let mut delayed = chat("message-8", REMOTE, 150, "earlier wall clock, later epoch");
    delayed.source_epoch = Some(8);
    record_expiring(&app, &delayed).unwrap();
    app.mark_timeline_message_read(LOCAL, GROUP, "message-7", &no_mentions)
        .unwrap();

    let row = app
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("chat row");
    assert_eq!(row.unread_count, 1);
    assert_eq!(
        row.first_unread_message_id_hex.as_deref(),
        Some("message-8")
    );

    let scan = app.retention_expiry_scan(LOCAL, GROUP, 300, 295).unwrap();
    assert!(scan.expired_unread);

    app.mark_timeline_message_read(LOCAL, GROUP, "message-8", &no_mentions)
        .unwrap();
    let scan = app.retention_expiry_scan(LOCAL, GROUP, 300, 295).unwrap();
    assert!(!scan.expired_unread);
}

// A legacy read state carries `(last_read_timeline_at,
// last_read_message_id_hex)` without a canonical order key; the scan falls
// back to the pair comparison the projection uses for those states.
#[test]
fn retention_scan_legacy_marker_uses_message_id_fence() {
    let store = setup_store();
    let app = store.app_storage();
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "INSERT INTO conversation_read_state (
                group_id_hex, last_read_message_id_hex, last_read_timeline_at,
                initialized_at, updated_at
             ) VALUES (?1, 'mmm', 100, 0, 1)",
            params![GROUP],
        )
        .unwrap();
    }
    record_expiring(&app, &chat("aaa", REMOTE, 100, "below the fence")).unwrap();
    record_expiring(&app, &chat("zzz", REMOTE, 100, "above the fence")).unwrap();

    let scan = app.retention_expiry_scan(LOCAL, GROUP, 200, 195).unwrap();
    assert!(scan.expired_unread);

    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE conversation_read_state
             SET last_read_message_id_hex = 'zzz' WHERE group_id_hex = ?1",
            params![GROUP],
        )
        .unwrap();
    let scan = app.retention_expiry_scan(LOCAL, GROUP, 200, 195).unwrap();
    assert!(!scan.expired_unread);
}

#[test]
fn retention_scan_without_read_cursor_keeps_received_rows() {
    let app = setup_store().app_storage();
    record_expiring(&app, &chat("their-message", REMOTE, 100, "hi")).unwrap();
    record_expiring(&app, &chat("my-message", LOCAL, 100, "mine")).unwrap();

    // No read state row at all: conservative, the received row blocks the
    // prune while the account's own sent rows never do.
    let scan = app.retention_expiry_scan(LOCAL, GROUP, 200, 195).unwrap();
    assert!(scan.expired_unread);
    assert!(scan.expired_rows);
}

/// An agent's own words in its subagent thread are never unread, so they
/// expire on time, with or without a read cursor.
#[test]
fn retention_scan_lets_an_agents_own_thread_words_expire() {
    let words = |id: &str, at: u64| StoredAppEvent {
        kind: cgka_traits::NIP22_COMMENT_KIND,
        ..chat_with_tags(
            id,
            REMOTE,
            at,
            "found the fixtures",
            vec![
                vec!["E".into(), "task".into()],
                vec!["K".into(), "1201".into()],
                vec!["P".into(), REMOTE.into()],
                vec!["e".into(), "task".into()],
                vec!["k".into(), "1201".into()],
            ],
        )
    };
    let app = setup_store().app_storage();
    record_expiring(&app, &words("words", 100)).unwrap();
    let scan = app.retention_expiry_scan(LOCAL, GROUP, 200, 195).unwrap();
    assert!(!scan.expired_unread);
    assert!(scan.expired_rows);

    app.initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();
    record_expiring(&app, &chat("read", REMOTE, 90, "hi")).unwrap();
    app.mark_timeline_message_read(LOCAL, GROUP, "read", &no_mentions)
        .unwrap();
    record_expiring(&app, &words("more-words", 110)).unwrap();
    let scan = app.retention_expiry_scan(LOCAL, GROUP, 200, 195).unwrap();
    assert!(!scan.expired_unread);
}

#[test]
fn retention_scan_stays_conservative_until_first_marker() {
    let app = setup_store().app_storage();
    // Initializing the read state of an empty group stores only the
    // first-open stamp; there is no cursor row to compare against yet.
    app.initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();
    record_expiring(&app, &chat("their-message", REMOTE, 100, "hi")).unwrap();

    let scan = app.retention_expiry_scan(LOCAL, GROUP, 200, 195).unwrap();
    assert!(scan.expired_unread);
}

#[test]
fn retention_scan_flags_only_rows_inside_the_skew_window() {
    let app = setup_store().app_storage();
    record_expiring(&app, &chat("recent", LOCAL, 148, "inside the band")).unwrap();
    record_expiring(&app, &chat("old", LOCAL, 140, "below the band")).unwrap();

    let scan = app.retention_expiry_scan(LOCAL, GROUP, 200, 195).unwrap();
    assert!(scan.skew_boundary_rows);
    assert!(scan.expired_rows);
    assert!(!scan.expired_unread);

    // The clock moves back below the recent row's expiry: the band empties,
    // only the old row's expiry remains.
    let scan = app.retention_expiry_scan(LOCAL, GROUP, 197, 195).unwrap();
    assert!(!scan.skew_boundary_rows);
    assert!(scan.expired_rows);
}

// The prune deletes on each row's pinned expiry, which keeps its source
// epoch's policy. A recent row under a short pinned retention is due and
// must block the prune while unread; an old row with no retention decision
// never prunes, so it must not make the group look prunable.
#[test]
fn retention_scan_follows_pinned_expiry_not_timeline_age() {
    let app = setup_store().app_storage();
    app.record_app_event(&chat("no-decision", REMOTE, 10, "never expires"))
        .unwrap();
    let scan = app.retention_expiry_scan(LOCAL, GROUP, 200, 195).unwrap();
    assert_eq!(scan, RetentionExpiryScan::default());

    let short = chat("short-retention", REMOTE, 180, "pinned at 5 s");
    app.record_app_event_with_retention(
        &short,
        Some(AppMessageRetentionDecision::new(short.recorded_at, 5)),
    )
    .unwrap();
    let scan = app.retention_expiry_scan(LOCAL, GROUP, 200, 195).unwrap();
    assert!(scan.expired_unread);
    assert!(scan.expired_rows);
}

// mdk#2628 4.2a: rows imported from a sibling's history.
const SOURCE_SLOT: [u8; 32] = [7; 32];

fn live(id: &str, epoch: u64, at: u64) -> StoredAppEvent {
    StoredAppEvent {
        source_epoch: Some(epoch),
        ..chat(id, REMOTE, at, "live")
    }
}

fn imported(
    id: &str,
    epoch: u64,
    at: u64,
    retention: Option<AppMessageRetentionDecision>,
) -> crate::ImportedAppEvent {
    crate::ImportedAppEvent {
        message_id_hex: id.to_owned(),
        source_epoch: epoch,
        sender: REMOTE.to_owned(),
        plaintext: "imported".to_owned(),
        kind: MARMOT_APP_EVENT_KIND_CHAT,
        tags: Vec::new(),
        created_at: at,
        retention,
        moderation_grant: None,
        file_keys: Vec::new(),
    }
}

#[test]
fn imported_rows_never_count_as_unread() {
    let app = setup_store().app_storage();
    app.record_app_event(&live("seen", 2, 20)).unwrap();
    app.mark_timeline_message_read(LOCAL, GROUP, "seen", &no_mentions)
        .unwrap();

    let outcome = app
        .import_app_events(
            GROUP,
            &SOURCE_SLOT,
            &[
                imported("before", 1, 10, None),
                imported("after", 3, 30, None),
            ],
            100,
        )
        .unwrap();
    let ids = outcome
        .update
        .messages
        .iter()
        .map(|message| message.message_id_hex.clone())
        .collect::<Vec<_>>();
    let row = app
        .refresh_chat_list_row_for_messages(LOCAL, GROUP, &ids, &no_mentions)
        .unwrap()
        .unwrap();
    assert_eq!(row.unread_count, 0);
    assert_eq!(row.last_read_message_id_hex.as_deref(), Some("seen"));

    app.record_app_event(&live("new", 4, 40)).unwrap();
    for row in [
        app.refresh_chat_list_row_for_messages(LOCAL, GROUP, &["new".to_owned()], &no_mentions),
        app.refresh_chat_list_row(LOCAL, GROUP, &no_mentions),
    ] {
        let row = row.unwrap().unwrap();
        assert_eq!(row.unread_count, 1);
        assert_eq!(row.first_unread_message_id_hex.as_deref(), Some("new"));
        assert_eq!(row.last_read_message_id_hex.as_deref(), Some("seen"));
    }
}

#[test]
fn an_import_never_displaces_a_pending_preview() {
    let app = setup_store().app_storage();
    app.record_app_event(&live("live", 3, 30)).unwrap();
    let mut pending = chat("pending", LOCAL, 50, "unsent");
    pending.source_message_id_hex = None;
    app.record_app_event(&pending).unwrap();
    let before = app
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .unwrap();
    assert_eq!(before.last_message.unwrap().message_id_hex, "pending");

    app.import_app_events(GROUP, &SOURCE_SLOT, &[imported("old", 1, 10, None)], 100)
        .unwrap();
    for row in [
        app.refresh_chat_list_row_for_messages(LOCAL, GROUP, &["old".to_owned()], &no_mentions),
        app.refresh_chat_list_row(LOCAL, GROUP, &no_mentions),
    ] {
        let row = row.unwrap().unwrap();
        assert_eq!(row.last_message.unwrap().message_id_hex, "pending");
        assert_eq!(row.activity_sort_at, before.activity_sort_at);
    }
}

#[test]
fn an_import_with_no_read_position_stays_read() {
    let app = setup_store().app_storage();
    app.initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();

    app.import_app_events(GROUP, &SOURCE_SLOT, &[imported("old", 1, 10, None)], 100)
        .unwrap();
    let row = app
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .unwrap();
    assert_eq!(row.unread_count, 0);
    assert_eq!(row.last_read_message_id_hex, None);

    // A live row still counts, as it does with no anchor.
    app.record_app_event(&live("new", 2, 20)).unwrap();
    let row = app
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .unwrap();
    assert_eq!(row.unread_count, 1);
}

#[test]
fn retention_scan_lets_imported_rows_expire_on_time() {
    let expiring = Some(AppMessageRetentionDecision::new(100, 50));
    for marked in [false, true] {
        let app = setup_store().app_storage();
        if marked {
            app.record_app_event(&live("seen", 0, 1)).unwrap();
            app.mark_timeline_message_read(LOCAL, GROUP, "seen", &no_mentions)
                .unwrap();
        }
        app.import_app_events(
            GROUP,
            &SOURCE_SLOT,
            &[imported("old", 1, 100, expiring)],
            120,
        )
        .unwrap();
        let scan = app.retention_expiry_scan(LOCAL, GROUP, 200, 195).unwrap();
        assert!(!scan.expired_unread, "marked read: {marked}");
        assert!(scan.expired_rows, "marked read: {marked}");
    }
}

#[test]
fn groups_with_expiring_app_events_discovers_hidden_and_expired_groups_only() {
    let store = setup_store();
    let app = store.app_storage();

    // Visible chat-list group with an expired row (expires at 100 + 50 = 150).
    let visible_expired = live("visible-expired", 0, 100);
    app.record_app_event_with_retention(
        &visible_expired,
        Some(AppMessageRetentionDecision::new(100, 50)),
    )
    .unwrap();

    // Non-chat-list/hidden group (no account_groups or chat_list_rows row) with an expired row.
    let mut hidden_expired = live("hidden-expired", 0, 100);
    hidden_expired.group_id_hex = "01".repeat(16);
    app.record_app_event_with_retention(
        &hidden_expired,
        Some(AppMessageRetentionDecision::new(100, 50)),
    )
    .unwrap();

    // Group with only a future-expiring row (expires at 100 + 500 = 600).
    let mut future_only = live("future-only", 0, 100);
    future_only.group_id_hex = "02".repeat(16);
    app.record_app_event_with_retention(
        &future_only,
        Some(AppMessageRetentionDecision::new(100, 500)),
    )
    .unwrap();

    // Group with only a non-expiring (NULL) row.
    let mut non_expiring = live("non-expiring", 0, 100);
    non_expiring.group_id_hex = "03".repeat(16);
    app.record_app_event(&non_expiring).unwrap();

    assert_eq!(
        app.groups_with_expiring_app_events(149).unwrap(),
        Vec::<String>::new()
    );
    let mut expected = vec!["01".repeat(16), GROUP.to_owned()];
    expected.sort();
    assert_eq!(app.groups_with_expiring_app_events(150).unwrap(), expected);
    let mut expected_at_600 = vec!["01".repeat(16), "02".repeat(16), GROUP.to_owned()];
    expected_at_600.sort();
    assert_eq!(
        app.groups_with_expiring_app_events(600).unwrap(),
        expected_at_600
    );
}

/// The next expiry after a time is the earliest pinned one strictly after it,
/// in any group, including one absent from the chat list; rows without an
/// expiry never count, and none after the time means `None` (mdk#3986).
#[test]
fn earliest_retention_expiry_after_finds_the_next_pinned_expiry_in_any_group() {
    let store = setup_store();
    let app = store.app_storage();
    assert_eq!(app.earliest_retention_expiry_after(0).unwrap(), None);

    // Chat-list group expiring at 100 + 50 = 150.
    app.record_app_event_with_retention(
        &live("visible", 0, 100),
        Some(AppMessageRetentionDecision::new(100, 50)),
    )
    .unwrap();
    // Group absent from the chat list expiring at 100 + 300 = 400.
    let mut hidden = live("hidden", 0, 100);
    hidden.group_id_hex = "01".repeat(16);
    app.record_app_event_with_retention(&hidden, Some(AppMessageRetentionDecision::new(100, 300)))
        .unwrap();
    // A row with no expiry.
    let mut non_expiring = live("non-expiring", 0, 100);
    non_expiring.group_id_hex = "02".repeat(16);
    app.record_app_event(&non_expiring).unwrap();

    assert_eq!(app.earliest_retention_expiry_after(0).unwrap(), Some(150));
    assert_eq!(app.earliest_retention_expiry_after(149).unwrap(), Some(150));
    assert_eq!(app.earliest_retention_expiry_after(150).unwrap(), Some(400));
    assert_eq!(app.earliest_retention_expiry_after(400).unwrap(), None);
}

/// Expiring-group discovery seeks the group-leading index group by group and
/// never scans `app_events`, so a group whose unread backlog keeps it deferred
/// does not make each call cost that backlog (mdk#3986).
#[test]
fn groups_with_expiring_app_events_seeks_group_by_group() {
    let store = setup_store();
    let plan = store
        .lock()
        .unwrap()
        .prepare(&format!(
            "EXPLAIN QUERY PLAN {GROUPS_WITH_EXPIRING_APP_EVENTS_SQL}"
        ))
        .unwrap()
        .query_map([0_i64], |row| row.get::<_, String>(3))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
        .join("\n");
    assert!(
        plan.contains("USING COVERING INDEX idx_app_events_group_retention_expiry"),
        "expiring-group discovery must seek the group-leading index: {plan}"
    );
    assert!(
        !plan.contains("SCAN app_events")
            && !plan.contains("SCAN next")
            && !plan.contains("SCAN expired"),
        "expiring-group discovery must never scan app_events: {plan}"
    );
}

/// In a chat with no read marker, an expired row from a blocked sender is not
/// unread, as the projection never counts it, so blocking the sender lets the
/// sweep prune it; before, it stayed deferred until the chat was read
/// (mdk#3986).
#[test]
fn retention_scan_without_a_read_marker_lets_a_blocked_senders_rows_expire() {
    let store = setup_store();
    let app = store.app_storage();
    record_expiring(
        &app,
        &chat("blocked", REMOTE, 100, "from a sender blocked later"),
    )
    .unwrap();
    let scan = app.retention_expiry_scan(LOCAL, GROUP, 200, 195).unwrap();
    assert!(
        scan.expired_unread,
        "with no read marker, an expired received row is unread"
    );

    store
        .lock()
        .unwrap()
        .execute("INSERT INTO user_blocks VALUES (?1, 0, 0)", [REMOTE])
        .unwrap();
    let scan = app.retention_expiry_scan(LOCAL, GROUP, 200, 195).unwrap();
    assert!(
        !scan.expired_unread,
        "a blocked sender's row is never unread"
    );
    assert!(scan.expired_rows);
}

/// The next-expiry read is one seek of the expiry-leading partial index, not a
/// walk of every expiring row, so its cost does not grow with retained
/// history (mdk#3986).
#[test]
fn earliest_retention_expiry_after_seeks_the_expiry_leading_index() {
    let store = setup_store();
    let plan = store
        .lock()
        .unwrap()
        .prepare(&format!(
            "EXPLAIN QUERY PLAN {EARLIEST_RETENTION_EXPIRY_AFTER_SQL}"
        ))
        .unwrap()
        .query_map([0_i64], |row| row.get::<_, String>(3))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
        .join("\n");
    assert!(
        plan.contains("SEARCH app_events USING COVERING INDEX idx_app_events_retention_expiry"),
        "the next-expiry read must seek the expiry-leading index: {plan}"
    );
}

/// mdk#3580: a device that stores a chat after it began (a sibling's copy,
/// a restore) anchors its creation at that moment, after all the history it
/// then imports. Creation orders only a chat with no activity; one with
/// messages sorts by its latest message, on every write path, and rows the
/// old rule wrote are rebuilt.
#[test]
fn imported_history_outranks_a_later_local_creation_anchor() {
    let named = |id: &str| StoredAccountGroup {
        group_id_hex: id.to_owned(),
        ..group()
    };
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    app.save_account_projection_state(
        &StoredAccountState {
            label: "alice".to_owned(),
            groups: vec![group(), named("22"), named("33")],
            ..StoredAccountState::default()
        },
        256,
        MAX_FUTURE_SKEW_SECS,
    )
    .unwrap();
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE account_groups SET conversation_created_at = CASE group_id_hex
                 WHEN ?1 THEN 1000 WHEN '22' THEN 2000 ELSE 1500 END",
            params![GROUP],
        )
        .unwrap();
    app.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();
    for (group_id, at) in [(GROUP, 20), ("22", 10)] {
        let id = format!("old-{group_id}");
        app.import_app_events(group_id, &SOURCE_SLOT, &[imported(&id, 1, at, None)], 3000)
            .unwrap();
        let row = app
            .refresh_chat_list_row_for_messages(LOCAL, group_id, &[id], &no_mentions)
            .unwrap()
            .unwrap();
        assert_eq!(row.activity_sort_at, at);
    }
    let order = |app: &SqliteAppStorage| {
        app.chat_list_rows(ChatListQuery::default())
            .unwrap()
            .into_iter()
            .map(|row| (row.group_id_hex, row.activity_sort_at))
            .collect::<Vec<_>>()
    };
    let expected = vec![
        ("33".to_owned(), 1500),
        (GROUP.to_owned(), 20),
        ("22".to_owned(), 10),
    ];
    assert_eq!(order(&app), expected);
    assert_projection_complete(&app, "incremental writes match the rebuild rule");

    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE chat_list_rows SET activity_sort_at = 1000 WHERE group_id_hex = ?1",
            params![GROUP],
        )
        .unwrap();
    app.ensure_chat_list_rows(LOCAL, &no_mentions).unwrap();
    assert_eq!(order(&app), expected);

    // Pruning the history leaves its retained floor, not the creation anchor.
    app.secure_prune_app_events_before(GROUP, 21, LOCAL, &no_mentions)
        .unwrap();
    assert_eq!(order(&app), expected);
    assert_projection_complete(&app, "the prune writes the rebuild rule");
    app.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();
    assert_eq!(order(&app), expected);
    assert_projection_complete(&app, "a pruned chat keeps its retained floor");
}

/// Debug output never carries avatar key material.
#[test]
fn debug_output_hides_avatar_keys() {
    let avatar = ChatListAvatar {
        image_hash_hex: "a1".repeat(32),
        image_key_hex: "b2".repeat(32),
        image_nonce_hex: "c3".repeat(12),
        image_upload_key_hex: "d4".repeat(32),
        media_type: Some("image/png".to_owned()),
    };
    let shown = format!("{avatar:?}");
    assert!(shown.contains(&avatar.image_hash_hex), "{shown}");
    assert!(!shown.contains(&avatar.image_key_hex), "{shown}");
    assert!(!shown.contains(&avatar.image_upload_key_hex), "{shown}");
}

/// mdk#1291: a peer's reaction delivers a failed send in the chat list, and
/// the delivered send keeps its failed-send rank. It does not jump ahead of
/// newer history as a pending send would, nor through the optimistic-head
/// order class a send that failed before its commit (no source epoch) has.
#[test]
fn peer_reaction_delivers_a_failed_preview_without_outranking_newer_history() {
    let store = setup_store().app_storage();
    let preview = |store: &SqliteAppStorage| {
        store
            .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
            .unwrap()
            .expect("chat row")
            .last_message
            .expect("preview")
    };
    let failed_send = |store: &SqliteAppStorage, id: &str, at: u64, epoch: Option<u64>| {
        let mut send = chat(id, LOCAL, at, "hello");
        send.direction = "sent".to_owned();
        send.source_message_id_hex = None;
        send.source_epoch = epoch;
        store.record_app_event(&send).unwrap();
        store
            .invalidate_app_event_by_message_id(GROUP, id, "local_publish_failed")
            .unwrap();
    };
    failed_send(&store, "mine", 10, Some(1));
    assert_eq!(
        preview(&store).delivery_state,
        ChatListMessageDeliveryState::Failed
    );
    store
        .record_app_event(&reaction("seen", REMOTE, "mine", 20))
        .unwrap();
    let delivered = preview(&store);
    assert_eq!(delivered.message_id_hex, "mine");
    assert_eq!(
        delivered.delivery_state,
        ChatListMessageDeliveryState::Delivered
    );

    let mut newer = chat("newer", REMOTE, 30, "later");
    newer.source_epoch = Some(1);
    store.record_app_event(&newer).unwrap();
    failed_send(&store, "late", 15, Some(1));
    store
        .record_app_event(&reaction("seen_late", REMOTE, "late", 40))
        .unwrap();
    assert_eq!(preview(&store).message_id_hex, "newer");

    failed_send(&store, "uncommitted", 16, None);
    store
        .record_app_event(&reaction("seen_uncommitted", REMOTE, "uncommitted", 41))
        .unwrap();
    assert_eq!(preview(&store).message_id_hex, "newer");
}

/// mdk#1291: a settled send stays delivered after retention prunes the peer
/// reaction that confirmed it, as for a send made before disappearing messages
/// were turned on. The kept receipt goes when the send itself goes.
#[test]
fn pruning_the_confirming_reaction_keeps_the_send_delivered() {
    let store = retention_store();
    let app = store.app_storage();
    let mut mine = chat("mine", LOCAL, 10, "hello");
    mine.direction = "sent".to_owned();
    mine.source_message_id_hex = None;
    app.record_app_event(&mine).unwrap();
    app.invalidate_app_event_by_message_id(GROUP, "mine", "local_publish_failed")
        .unwrap();
    app.record_app_event_with_retention(
        &reaction("seen", REMOTE, "mine", 20),
        Some(AppMessageRetentionDecision::new(20, 30)),
    )
    .unwrap();
    let delivery = |app: &SqliteAppStorage| {
        let row = app.timeline_message(GROUP, "mine").unwrap().unwrap();
        (row.invalidation_status, row.recipient_confirmed)
    };
    assert_eq!(delivery(&app), (None, true));

    app.secure_prune_expired_app_events(GROUP, 60, LOCAL, &no_mentions)
        .unwrap();
    assert_eq!(
        delivery(&app),
        (None, true),
        "the receipt outlives the reaction"
    );
    app.rebuild_message_timeline_for_group(GROUP).unwrap();
    assert_eq!(delivery(&app), (None, true), "and survives a rebuild");
    assert!(app.timeline_message(GROUP, "seen").unwrap().is_none());
}

/// Only a pruned reaction that was the peer's evidence keeps a receipt. Pruning
/// the account's own reaction, or a peer reaction already retracted, keeps
/// nothing, so retracting the live evidence afterwards still unsettles the send.
#[test]
fn pruning_a_reaction_that_was_not_evidence_keeps_no_receipt() {
    for (pruned, pruned_sender, retract_pruned) in [("own", LOCAL, false), ("taken", REMOTE, true)]
    {
        let store = retention_store();
        let app = store.app_storage();
        let mut mine = chat("mine", LOCAL, 10, "hello");
        mine.direction = "sent".to_owned();
        mine.source_message_id_hex = None;
        app.record_app_event(&mine).unwrap();
        app.invalidate_app_event_by_message_id(GROUP, "mine", "local_publish_failed")
            .unwrap();
        app.record_app_event_with_retention(
            &reaction(pruned, pruned_sender, "mine", 20),
            Some(AppMessageRetentionDecision::new(20, 30)),
        )
        .unwrap();
        if retract_pruned {
            let mut undo = chat("undo-taken", pruned_sender, 21, "");
            undo.kind = cgka_traits::app_event::MARMOT_APP_EVENT_KIND_DELETE;
            undo.tags = vec![vec![EVENT_REF_TAG.to_owned(), pruned.to_owned()]];
            app.record_app_event(&undo).unwrap();
        }
        app.record_app_event(&reaction("evidence", REMOTE, "mine", 22))
            .unwrap();
        let delivery = |app: &SqliteAppStorage| {
            let row = app.timeline_message(GROUP, "mine").unwrap().unwrap();
            (row.invalidation_status, row.recipient_confirmed)
        };
        assert_eq!(
            delivery(&app),
            (None, true),
            "{pruned}: the live peer reaction settles it"
        );

        app.secure_prune_expired_app_events(GROUP, 60, LOCAL, &no_mentions)
            .unwrap();
        let mut retract = chat("undo-evidence", REMOTE, 70, "");
        retract.kind = cgka_traits::app_event::MARMOT_APP_EVENT_KIND_DELETE;
        retract.tags = vec![vec![EVENT_REF_TAG.to_owned(), "evidence".to_owned()]];
        app.record_app_event(&retract).unwrap();
        assert_eq!(
            delivery(&app),
            (Some("local_publish_failed".to_owned()), false),
            "{pruned}: pruning it kept no receipt"
        );
    }
}

#[test]
fn reinit_stitched_chat_list_aggregates_unread_mentions_projection_completeness_and_terminal_direct_exclusion()
 {
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let g1 = "01".repeat(32);
    let g2 = "02".repeat(32);
    app.save_account_projection_state(
        &StoredAccountState {
            label: "alice".to_owned(),
            groups: vec![group_with_id(&g1), group_with_id(&g2)],
            ..StoredAccountState::default()
        },
        256,
        300,
    )
    .unwrap();
    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO conversation_read_state(group_id_hex, initialized_at, updated_at)
             VALUES (?1, 0, 0)",
            [&g1],
        )
        .unwrap();

    store
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: GroupId::new(hex::decode(&g1).unwrap()),
            successor_group_id: GroupId::new(hex::decode(&g2).unwrap()),
            old_group_epoch: EpochId(3),
            new_ciphersuite: 0x0021,
            authenticated_at: Timestamp(100),
        })
        .unwrap();
    store.stitch_all_pending_reinit_continuity(120).unwrap();

    app.record_app_event(&StoredAppEvent {
        group_id_hex: g1.clone(),
        ..chat_with_tags(
            "g1-mention",
            REMOTE,
            10,
            "ping in g1",
            vec![vec!["p".to_owned(), LOCAL.to_owned()]],
        )
    })
    .unwrap();
    app.record_app_event(&StoredAppEvent {
        group_id_hex: g2.clone(),
        ..chat("g2-plain", REMOTE, 20, "after reinit")
    })
    .unwrap();

    // Prime unread cache with mention classifier via refresh_chat_list_row,
    // then verify folder_unread_mentions finds G2 via G1's mention tags.
    let refreshed = app
        .refresh_chat_list_row(LOCAL, &g2, &mentions_local)
        .unwrap()
        .unwrap();
    assert_eq!(refreshed.unread_count, 2);
    assert_eq!(refreshed.unread_mention_count, 1);

    let mention_groups = app
        .folder_unread_mentions(|tags| tags.iter().any(|t| t.get(1).is_some_and(|v| v == LOCAL)))
        .unwrap();
    assert_eq!(mention_groups, vec![g2.clone()]);

    let row = app.chat_list_row(&g2).unwrap().unwrap();
    assert_eq!(row.unread_count, 2);
    assert_eq!(row.unread_mention_count, 1);
    assert_eq!(
        row.first_unread_message_id_hex.as_deref(),
        Some("g1-mention")
    );
    assert!(
        app.chat_list_rows(ChatListQuery::default())
            .unwrap()
            .iter()
            .all(|r| r.group_id_hex != g1)
    );

    app.mark_timeline_message_read(LOCAL, &g2, "g1-mention", &mentions_local)
        .unwrap();
    let after_read = app.chat_list_row(&g2).unwrap().unwrap();
    assert_eq!(after_read.unread_count, 1);
    assert_eq!(after_read.unread_mention_count, 0);
    assert_eq!(
        after_read.first_unread_message_id_hex.as_deref(),
        Some("g2-plain")
    );

    // Continuity projection completeness check passes when consistent, fails when stale.
    {
        let conn = store.lock().unwrap();
        assert!(continuity_chat_list_projection_complete_tx(&conn).unwrap());
        conn.execute(
            "UPDATE chat_list_rows SET last_message_id_hex = NULL WHERE group_id_hex = ?1",
            rusqlite::params![&g2],
        )
        .unwrap();
        assert!(!continuity_chat_list_projection_complete_tx(&conn).unwrap());
    }

    // Terminal non-superseded Reinitialized direct row is excluded from reuse.
    let peer = "bb".repeat(32);
    let local = "aa".repeat(32);
    let mut terminal_reinit = direct_row("reinit-terminal", 900);
    terminal_reinit.lifecycle_state = cgka_traits::GroupLifecycleState::Reinitialized;
    let memberships =
        std::collections::HashMap::from([("reinit-terminal".to_owned(), roster(&local, &peer))]);
    let picked =
        select_reusable_direct_conversation(&[terminal_reinit], &local, &peer, &memberships);
    assert!(picked.is_none());
}

#[test]
fn reinit_chat_list_ignores_stale_pending_send_and_hydrates_group_system_preview() {
    use cgka_traits::app_event::GROUP_SYSTEM_TYPE_MEMBER_ADDED;
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let g1 = "01".repeat(32);
    let g2 = "02".repeat(32);
    let mut ag1 = group();
    ag1.group_id_hex = g1.clone();
    ag1.direct_member_ids_hex = None;
    let mut ag2 = group();
    ag2.group_id_hex = g2.clone();
    ag2.direct_member_ids_hex = None;
    app.save_account_projection_state(
        &StoredAccountState {
            label: "alice".to_owned(),
            groups: vec![ag1, ag2],
            ..StoredAccountState::default()
        },
        256,
        300,
    )
    .unwrap();
    store
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: GroupId::new(hex::decode(&g1).unwrap()),
            successor_group_id: GroupId::new(hex::decode(&g2).unwrap()),
            old_group_epoch: EpochId(2),
            new_ciphersuite: 0x0021,
            authenticated_at: Timestamp(100),
        })
        .unwrap();
    app.initialize_chat_read_state(LOCAL, &g1, &no_mentions)
        .unwrap();
    store.stitch_all_pending_reinit_continuity(120).unwrap();

    // Record an authenticated group-system event in G1, plus an unconfirmed pending send older than high water.
    let payload = serde_json::json!({
        "v": 1,
        "system_type": GROUP_SYSTEM_TYPE_MEMBER_ADDED,
        "text": "",
        "data": { "actor": LOCAL, "subject": REMOTE }
    })
    .to_string();
    let mut sys = group_system(
        "g1-sys",
        REMOTE,
        10,
        GROUP_SYSTEM_TYPE_MEMBER_ADDED,
        &payload,
    );
    sys.group_id_hex = g1.clone();
    app.record_app_event(&sys).unwrap();

    // Advance accepted activity high water via a newer G2 message, then add a stale pending send on G1
    // at an older timeline timestamp with invalidated = 0, local_send = 1, and low insert_order.
    let mut stale_pending = chat("g1-stale-pending", LOCAL, 15, "stale pending");
    stale_pending.direction = "sent".to_owned();
    stale_pending.source_message_id_hex = None;
    app.record_app_event(&StoredAppEvent {
        group_id_hex: g1.clone(),
        ..stale_pending
    })
    .unwrap();
    let g2_msg = StoredAppEvent {
        group_id_hex: g2.clone(),
        ..chat("g2-real", REMOTE, 20, "real newest")
    };
    app.record_app_event(&g2_msg).unwrap();
    // Duplicate message_id across hops is counted once in unread_count.
    app.record_app_event(&StoredAppEvent {
        group_id_hex: g1,
        source_message_id_hex: Some("source-g2-real-dup-g1".to_owned()),
        ..chat("g2-real", REMOTE, 19, "dup in g1")
    })
    .unwrap();
    let refreshed = app
        .refresh_chat_list_row(LOCAL, &g2, &no_mentions)
        .unwrap()
        .unwrap();
    assert_eq!(
        refreshed
            .last_message
            .as_ref()
            .map(|p| p.message_id_hex.as_str()),
        Some("g2-real")
    );
    assert_eq!(refreshed.unread_count, 2);

    // Invalidating G2's real message falls back to G1's group-system preview, skipping the stale pending send
    // whose high-water precedes G2's accepted activity.
    app.invalidate_app_event_by_message_id(&g2, "g2-real", "withdrawn")
        .unwrap();
    let row = app
        .refresh_chat_list_row(LOCAL, &g2, &no_mentions)
        .unwrap()
        .unwrap();
    assert_eq!(
        row.last_message.as_ref().map(|p| p.message_id_hex.as_str()),
        Some("g1-sys")
    );
    assert!(
        row.last_message
            .as_ref()
            .and_then(|p| p.group_system.as_ref())
            .is_some(),
        "stitched group-system preview from G1 must preserve provenance when hydrated on G2"
    );
}

#[test]
fn reinit_retention_expiry_scan_uses_hop_cursor_on_predecessor_and_head() {
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let g1 = "01".repeat(32);
    let g2 = "02".repeat(32);
    app.save_account_projection_state(
        &StoredAccountState {
            label: "alice".to_owned(),
            groups: vec![group_with_id(&g1), group_with_id(&g2)],
            ..StoredAccountState::default()
        },
        256,
        300,
    )
    .unwrap();
    store
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: GroupId::new(hex::decode(&g1).unwrap()),
            successor_group_id: GroupId::new(hex::decode(&g2).unwrap()),
            old_group_epoch: EpochId(2),
            new_ciphersuite: 0x0021,
            authenticated_at: Timestamp(100),
        })
        .unwrap();
    store.stitch_all_pending_reinit_continuity(120).unwrap();

    app.record_app_event_with_retention(
        &StoredAppEvent {
            group_id_hex: g1.clone(),
            ..chat("g1-expiring", REMOTE, 100, "old hop unread")
        },
        Some(AppMessageRetentionDecision::new(100, 50)),
    )
    .unwrap();
    app.record_app_event_with_retention(
        &StoredAppEvent {
            group_id_hex: g2.clone(),
            ..chat("g2-expiring-1", REMOTE, 100, "new hop read")
        },
        Some(AppMessageRetentionDecision::new(100, 50)),
    )
    .unwrap();
    app.record_app_event_with_retention(
        &StoredAppEvent {
            group_id_hex: g2.clone(),
            ..chat("g2-expiring-2", REMOTE, 110, "new hop unread")
        },
        Some(AppMessageRetentionDecision::new(110, 50)),
    )
    .unwrap();

    // Mark g2-expiring-1 read via head g2:
    // - g1 is now strictly before the head's read cursor (`HopReadCursor::BeforeMarker`), so g1's
    //   expired message is no longer considered unread and can be pruned cleanly.
    // - g2 still has g2-expiring-2 unread (`HopReadCursor::Shifted`), so g2 reports expired_unread = true.
    app.mark_timeline_message_read(LOCAL, &g2, "g2-expiring-1", &no_mentions)
        .unwrap();
    let scan_g1 = app.retention_expiry_scan(LOCAL, &g1, 200, 195).unwrap();
    assert!(scan_g1.expired_rows);
    assert!(!scan_g1.expired_unread);

    let scan_g2 = app.retention_expiry_scan(LOCAL, &g2, 200, 195).unwrap();
    assert!(scan_g2.expired_rows);
    assert!(scan_g2.expired_unread);

    // Reading g2-expiring-2 clears expired_unread on g2 as well.
    app.mark_timeline_message_read(LOCAL, &g2, "g2-expiring-2", &no_mentions)
        .unwrap();
    let scan_g2_after = app.retention_expiry_scan(LOCAL, &g2, 200, 195).unwrap();
    assert!(!scan_g2_after.expired_unread);
}

#[test]
fn reinit_reconciling_head_local_send_preserves_shifted_read_marker_and_zero_unread() {
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let g1 = "11".repeat(32);
    let g2 = "12".repeat(32);
    app.save_account_projection_state(
        &StoredAccountState {
            label: "alice".to_owned(),
            groups: vec![group_with_id(&g1), group_with_id(&g2)],
            ..StoredAccountState::default()
        },
        256,
        300,
    )
    .unwrap();
    store
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: GroupId::new(hex::decode(&g1).unwrap()),
            successor_group_id: GroupId::new(hex::decode(&g2).unwrap()),
            old_group_epoch: EpochId(5),
            new_ciphersuite: 0x0021,
            authenticated_at: Timestamp(100),
        })
        .unwrap();
    store.stitch_all_pending_reinit_continuity(120).unwrap();

    app.record_app_event(&StoredAppEvent {
        group_id_hex: g1.clone(),
        source_epoch: Some(5),
        ..chat("g1-msg", REMOTE, 100, "before upgrade")
    })
    .unwrap();
    app.record_app_event(&StoredAppEvent {
        group_id_hex: g2.clone(),
        source_epoch: Some(1),
        ..chat("g2-peer", REMOTE, 200, "after upgrade")
    })
    .unwrap();

    // Record an optimistic local send in head G2 and mark it read.
    app.record_app_event(&StoredAppEvent {
        group_id_hex: g2.clone(),
        message_id_hex: "g2-local-send".to_owned(),
        source_message_id_hex: None,
        source_epoch: None,
        direction: "sent".to_owned(),
        sender: LOCAL.to_owned(),
        plaintext: "optimistic send".to_owned(),
        kind: MARMOT_APP_EVENT_KIND_CHAT,
        tags: Vec::new(),
        recorded_at: 210,
        received_at: 210,
        origin_commit_id: None,
        moderation_grant: false,
    })
    .unwrap();
    let row_before = app
        .mark_timeline_message_read(LOCAL, &g2, "g2-local-send", &no_mentions)
        .unwrap()
        .unwrap();
    assert_eq!(row_before.unread_count, 0);

    // Reconcile that optimistic send to delivered MLS history (triggers synchronize_read_marker_tx).
    app.record_app_event(&StoredAppEvent {
        group_id_hex: g2.clone(),
        message_id_hex: "g2-local-send".to_owned(),
        source_message_id_hex: Some("g2-local-send-wrapper".to_owned()),
        source_epoch: Some(1),
        direction: "sent".to_owned(),
        sender: LOCAL.to_owned(),
        plaintext: "optimistic send".to_owned(),
        kind: MARMOT_APP_EVENT_KIND_CHAT,
        tags: Vec::new(),
        recorded_at: 210,
        received_at: 215,
        origin_commit_id: Some("commit-local-send".to_owned()),
        moderation_grant: false,
    })
    .unwrap();

    let synced_class: i64 = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT last_read_order_class FROM conversation_read_state WHERE group_id_hex = ?1",
            rusqlite::params![&g2],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        synced_class, 5,
        "reconciling a stitched head local send must keep hop_idx * 4 + 1 = 5"
    );
    let row_after = app
        .refresh_chat_list_row(LOCAL, &g2, &no_mentions)
        .unwrap()
        .unwrap();
    assert_eq!(row_after.unread_count, 0);

    // Also verify rebuilding predecessor G1 preserves a G1-anchored read marker stored on head G2.
    app.save_account_projection_state(
        &StoredAccountState {
            label: "alice".to_owned(),
            groups: vec![group_with_id(&g1), group_with_id(&g2)],
            ..StoredAccountState::default()
        },
        256,
        300,
    )
    .unwrap();
    store
        .lock()
        .unwrap()
        .execute(
            "DELETE FROM conversation_read_state WHERE group_id_hex = ?1",
            rusqlite::params![&g2],
        )
        .unwrap();
    app.mark_timeline_message_read(LOCAL, &g2, "g1-msg", &no_mentions)
        .unwrap();
    // Corrupt G2's class first so rebuilding predecessor G1 actively proves it restores 1.
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE conversation_read_state SET last_read_order_class = 9 WHERE group_id_hex = ?1",
            rusqlite::params![&g2],
        )
        .unwrap();
    app.rebuild_message_timeline_for_group(&g1).unwrap();
    let g1_synced_class: i64 = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT last_read_order_class FROM conversation_read_state WHERE group_id_hex = ?1",
            rusqlite::params![&g2],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(g1_synced_class, 1);
    let rebuilt_row = app
        .refresh_chat_list_row(LOCAL, &g2, &no_mentions)
        .unwrap()
        .unwrap();
    // g1-msg is read, g2-local-send is our own sent message, so only g2-peer remains unread.
    assert_eq!(rebuilt_row.unread_count, 1);
    assert_eq!(
        rebuilt_row.first_unread_message_id_hex.as_deref(),
        Some("g2-peer")
    );
}

fn group_with_id(group_id_hex: &str) -> StoredAccountGroup {
    let mut g = group();
    g.group_id_hex = group_id_hex.to_owned();
    g
}

/// mdk#4181: a pin named by a head resolved just before a `ReInit` stitch pins
/// the successor and reports it, so the caller's `PinOrderChanged` names the
/// chat the transaction pinned.
#[test]
fn chat_pin_named_by_a_head_resolved_before_a_stitch_reports_the_successor() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let (old, new) = ("a1".repeat(16), "b2".repeat(16));
    let stale_head = app.resolve_reinit_lineage_head_hex_rw(&old).unwrap();
    store.stitch_reinit_chat_for_test(&old, &new);

    let (state, pinned) = app.set_chat_pinned_at_head(&stale_head, true).unwrap();
    assert_eq!(pinned, new);
    assert_eq!(state.ordered_group_ids, vec![new]);
}

/// Regression for #4433: unread expired rows must protect only themselves (and
/// their modifiers) without freezing pruning of older already-read expired rows,
/// own sent expired rows, or blocked-sender expired rows in the same group.
#[test]
fn retention_scan_and_partial_prune_prune_read_rows_while_keeping_unread_and_modifiers() {
    use cgka_traits::app_components::{
        ENCRYPTED_MEDIA_FORMAT_V2, GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
    };
    use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_EDIT, MARMOT_APP_EVENT_KIND_REACTION};

    let store = setup_store();
    let app = store.app_storage();
    let blocked_peer = "dd".repeat(32);
    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO user_blocks(public_key, is_private, created_at_ms) VALUES (?1, 0, 1)",
            params![&blocked_peer],
        )
        .unwrap();

    app.initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();

    // Epoch 1: read media message whose epoch secret should retire once pruned.
    app.remember_encrypted_media_epoch_secret(
        GROUP,
        GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
        1,
        &[0xA1; 32],
    )
    .unwrap();
    let mut read_media = chat_with_tags(
        "m1-read-media",
        REMOTE,
        100,
        "read photo caption",
        vec![vec![
            "imeta".to_owned(),
            "url https://blossom.example/read-blob".to_owned(),
            "m image/png".to_owned(),
            format!("x {}", "11".repeat(32)),
            "n deadbeef".to_owned(),
            format!("v {ENCRYPTED_MEDIA_FORMAT_V2}"),
        ]],
    );
    read_media.source_epoch = Some(1);
    record_expiring(&app, &read_media).unwrap();

    // Epoch 2: unread message plus an edit and reaction targeting it; its media
    // epoch secret must stay intact while unread.
    app.remember_encrypted_media_epoch_secret(
        GROUP,
        GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
        2,
        &[0xB2; 32],
    )
    .unwrap();
    let mut unread_msg = chat_with_tags(
        "m2-unread",
        REMOTE,
        110,
        "unread original",
        vec![vec![
            "imeta".to_owned(),
            "url https://blossom.example/unread-blob".to_owned(),
            "m image/png".to_owned(),
            format!("x {}", "22".repeat(32)),
            "n cafebabe".to_owned(),
            format!("v {ENCRYPTED_MEDIA_FORMAT_V2}"),
        ]],
    );
    unread_msg.source_epoch = Some(2);
    record_expiring(&app, &unread_msg).unwrap();

    let unread_edit = StoredAppEvent {
        kind: MARMOT_APP_EVENT_KIND_EDIT,
        source_epoch: Some(2),
        ..chat_with_tags(
            "m2-edit",
            REMOTE,
            112,
            "unread edited body",
            vec![vec!["e".to_owned(), "m2-unread".to_owned()]],
        )
    };
    record_expiring(&app, &unread_edit).unwrap();

    let unread_react = StoredAppEvent {
        kind: MARMOT_APP_EVENT_KIND_REACTION,
        source_epoch: Some(2),
        ..chat_with_tags(
            "m2-react",
            REMOTE,
            113,
            "🔥",
            vec![vec!["e".to_owned(), "m2-unread".to_owned()]],
        )
    };
    record_expiring(&app, &unread_react).unwrap();

    // Own sent message and blocked-sender message newer than m2-unread: neither
    // counts as unread, so both must prune in the first partial sweep.
    let mut sent_after = chat("m3-sent", LOCAL, 115, "my sent message");
    sent_after.direction = "sent".to_owned();
    sent_after.source_epoch = Some(2);
    record_expiring(&app, &sent_after).unwrap();

    let mut blocked_after = chat("m4-blocked", &blocked_peer, 120, "blocked spam");
    blocked_after.source_epoch = Some(2);
    record_expiring(&app, &blocked_after).unwrap();

    // Mark m1-read-media as the read marker (so m1 is read and m2 is unread).
    app.mark_timeline_message_read(LOCAL, GROUP, "m1-read-media", &no_mentions)
        .unwrap();

    let scan = app.retention_expiry_scan(LOCAL, GROUP, 200, 195).unwrap();
    assert!(!scan.skew_boundary_rows);
    assert!(scan.expired_rows);
    assert!(scan.expired_unread);
    assert!(
        scan.prunable_expired_rows,
        "read, sent, and blocked expired rows must be reported prunable despite m2-unread"
    );

    let first = app
        .secure_prune_read_expired_app_events(GROUP, 195, LOCAL, &no_mentions)
        .unwrap();
    assert_eq!(first.pruned_messages, 3);
    assert_eq!(first.pruned_media_epoch_secrets, 1);

    // Forensic SQLite check: m1, m3, m4 are gone; m2 + its edit + its reaction survive.
    let remaining_event_ids: Vec<String> = {
        let conn = store.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT message_id_hex FROM app_events
                 WHERE group_id_hex = ?1 ORDER BY message_id_hex",
            )
            .unwrap();
        stmt.query_map(params![GROUP], |row| row.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };
    assert_eq!(
        remaining_event_ids,
        vec!["m2-edit", "m2-react", "m2-unread"]
    );

    // Epoch 1 media secret retired; epoch 2 media secret kept for unread m2.
    assert!(
        app.encrypted_media_epoch_secret(GROUP, GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID, 1)
            .unwrap()
            .is_none()
    );
    assert!(
        app.encrypted_media_epoch_secret(GROUP, GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID, 2)
            .unwrap()
            .is_some()
    );

    // Unread message keeps its edit, reaction, and unread badge even though the
    // read-marker row (m1-read-media) itself was pruned.
    let timeline_m2 = app.timeline_message(GROUP, "m2-unread").unwrap().unwrap();
    assert_eq!(timeline_m2.plaintext, "unread edited body");
    assert_eq!(
        timeline_m2.reactions.by_emoji.get("🔥").map(Vec::as_slice),
        Some([REMOTE.to_owned()].as_slice())
    );
    let chat_row = app.chat_list_row(GROUP).unwrap().unwrap();
    assert_eq!(chat_row.unread_count, 1);
    assert_eq!(
        chat_row.first_unread_message_id_hex.as_deref(),
        Some("m2-unread")
    );

    // Second scan sees only unread m2 + its modifiers -> prunable_expired_rows = false!
    let scan_after = app.retention_expiry_scan(LOCAL, GROUP, 200, 195).unwrap();
    assert!(scan_after.expired_rows);
    assert!(scan_after.expired_unread);
    assert!(
        !scan_after.prunable_expired_rows,
        "only unread row and its modifiers remain; sweep must not spin"
    );
    let noop = app
        .secure_prune_read_expired_app_events(GROUP, 195, LOCAL, &no_mentions)
        .unwrap();
    assert_eq!(noop.pruned_messages, 0);

    // Marking m2-unread read makes all three remaining rows prunable.
    app.mark_timeline_message_read(LOCAL, GROUP, "m2-unread", &no_mentions)
        .unwrap();
    let scan_read = app.retention_expiry_scan(LOCAL, GROUP, 200, 195).unwrap();
    assert!(!scan_read.expired_unread);
    assert!(scan_read.prunable_expired_rows);
    let final_prune = app
        .secure_prune_read_expired_app_events(GROUP, 195, LOCAL, &no_mentions)
        .unwrap();
    assert_eq!(final_prune.pruned_messages, 3);
    assert_eq!(final_prune.pruned_media_epoch_secrets, 1);
    assert!(
        app.encrypted_media_epoch_secret(GROUP, GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID, 2)
            .unwrap()
            .is_none()
    );
}

#[test]
fn retention_scan_without_read_cursor_prunes_sent_and_blocked_while_keeping_received() {
    let store = setup_store();
    let app = store.app_storage();
    let blocked_peer = "ee".repeat(32);
    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO user_blocks(public_key, is_private, created_at_ms) VALUES (?1, 0, 1)",
            params![&blocked_peer],
        )
        .unwrap();

    record_expiring(&app, &chat("their-msg", REMOTE, 100, "received unread")).unwrap();
    let mut my_msg = chat("my-msg", LOCAL, 105, "sent message");
    my_msg.direction = "sent".to_owned();
    record_expiring(&app, &my_msg).unwrap();
    record_expiring(&app, &chat("blocked-msg", &blocked_peer, 110, "blocked")).unwrap();

    let scan = app.retention_expiry_scan(LOCAL, GROUP, 200, 195).unwrap();
    assert!(scan.expired_rows);
    assert!(scan.expired_unread);
    assert!(scan.prunable_expired_rows);

    let pruned = app
        .secure_prune_read_expired_app_events(GROUP, 195, LOCAL, &no_mentions)
        .unwrap();
    assert_eq!(pruned.pruned_messages, 2);

    let scan_after = app.retention_expiry_scan(LOCAL, GROUP, 200, 195).unwrap();
    assert!(scan_after.expired_rows);
    assert!(scan_after.expired_unread);
    assert!(!scan_after.prunable_expired_rows);
    assert!(app.timeline_message(GROUP, "their-msg").unwrap().is_some());
}

#[test]
fn retention_scan_stitched_successor_with_only_protected_modifier_does_not_schedule_empty_prune() {
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let store = setup_store();
    let app = store.app_storage();
    let pred = GroupId::new(vec![0xaa; 16]);
    let succ = GroupId::new(vec![0xbb; 16]);
    let pred_hex = hex::encode(pred.as_slice());
    let succ_hex = hex::encode(succ.as_slice());

    // Seed pred and succ groups and stitch pred -> succ.
    {
        let conn = store.lock().unwrap();
        for (gid, hex_id) in [(&pred, &pred_hex), (&succ, &succ_hex)] {
            conn.execute(
                "INSERT INTO cgka_groups(id, epoch, record) VALUES (?1, 1, x'00')",
                params![gid.as_slice()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES (?1, '', 100)",
                params![hex_id],
            )
            .unwrap();
        }
    }
    store
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: pred,
            successor_group_id: succ,
            old_group_epoch: EpochId(1),
            new_ciphersuite: 0x0021,
            authenticated_at: Timestamp(120),
        })
        .unwrap();
    store.stitch_all_pending_reinit_continuity(125).unwrap();

    // Predecessor has an expired unread message (no read cursor yet).
    let mut pred_msg = chat("pred-unread", REMOTE, 100, "unread in predecessor");
    pred_msg.group_id_hex = pred_hex.clone();
    record_expiring(&app, &pred_msg).unwrap();

    // Successor has ONLY an expired reaction targeting the predecessor's unread message.
    let mut succ_react = chat("succ-react", REMOTE, 130, "👍");
    succ_react.group_id_hex = succ_hex.clone();
    succ_react.kind = cgka_traits::MARMOT_APP_EVENT_KIND_REACTION;
    succ_react.tags = vec![vec!["e".to_owned(), "pred-unread".to_owned()]];
    record_expiring(&app, &succ_react).unwrap();

    // Successor scan must see `prunable_expired_rows == false` so the sweep does
    // not repeatedly schedule an empty prune.
    let scan = app
        .retention_expiry_scan(LOCAL, &succ_hex, 200, 195)
        .unwrap();
    assert!(scan.expired_rows);
    assert!(!scan.prunable_expired_rows);
    let noop = app
        .secure_prune_read_expired_app_events(&succ_hex, 195, LOCAL, &no_mentions)
        .unwrap();
    assert_eq!(noop.pruned_messages, 0);

    // Once the predecessor's message is read, the successor's reaction becomes prunable.
    app.mark_timeline_message_read(LOCAL, &succ_hex, "pred-unread", &no_mentions)
        .unwrap();
    let scan_after = app
        .retention_expiry_scan(LOCAL, &succ_hex, 200, 195)
        .unwrap();
    assert!(scan_after.prunable_expired_rows);
    let pruned = app
        .secure_prune_read_expired_app_events(&succ_hex, 195, LOCAL, &no_mentions)
        .unwrap();
    assert_eq!(pruned.pruned_messages, 1);
}

#[test]
fn latest_chat_list_activity_in_chain_uses_indexed_per_hop_plan_and_preserves_ranking() {
    // mdk#4517: multi-hop preview selection must resolve per hop via the
    // indexed preview / insert-order plans rather than scanning every message
    // across a stitched chain, while preserving pending-demotion and hop order.
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;

    let store = setup_store();
    let app = store.app_storage();
    let pred = GroupId::new(vec![0xc1; 16]);
    let succ = GroupId::new(vec![0xc2; 16]);
    let pred_hex = hex::encode(pred.as_slice());
    let succ_hex = hex::encode(succ.as_slice());
    {
        let conn = store.lock().unwrap();
        for (gid, hex_id) in [(&pred, &pred_hex), (&succ, &succ_hex)] {
            conn.execute(
                "INSERT INTO cgka_groups(id, epoch, record) VALUES (?1, 1, x'00')",
                params![gid.as_slice()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES (?1, '', 100)",
                params![hex_id],
            )
            .unwrap();
        }
    }
    store
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: pred,
            successor_group_id: succ,
            old_group_epoch: EpochId(1),
            new_ciphersuite: 0x0021,
            authenticated_at: Timestamp(120),
        })
        .unwrap();
    store.stitch_all_pending_reinit_continuity(125).unwrap();

    // Seed 200 accepted messages on predecessor, plus an unresolved local send
    // on predecessor that precedes successor's accepted history.
    for i in 0..200u64 {
        let mut msg = chat(&format!("pred-{i:04}"), REMOTE, 100 + i, "pred history");
        msg.group_id_hex = pred_hex.clone();
        msg.source_epoch = Some(1);
        app.record_app_event(&msg).unwrap();
    }
    let mut stale_pending = chat("pred-pending", LOCAL, 999, "older pending on pred");
    stale_pending.group_id_hex = pred_hex.clone();
    stale_pending.source_message_id_hex = None;
    stale_pending.source_epoch = None;
    app.record_app_event(&stale_pending).unwrap();

    // Successor receives an accepted message -> displaces predecessor's older pending send.
    let mut succ_accepted = chat("succ-accepted", REMOTE, 50, "accepted on succ");
    succ_accepted.group_id_hex = succ_hex.clone();
    succ_accepted.source_epoch = Some(1);
    app.record_app_event(&succ_accepted).unwrap();

    let row = app
        .refresh_chat_list_row(LOCAL, &succ_hex, &no_mentions)
        .unwrap()
        .expect("chat list row");
    assert_eq!(
        row.last_message.as_ref().map(|m| m.message_id_hex.as_str()),
        Some("succ-accepted")
    );

    // Bounded VM steps: per-hop indexed selection over 202 messages stays tiny
    // instead of scanning and sorting every row in the chain.
    {
        use crate::base::query_work_test_support::{QUERY_MEASUREMENT, measured};
        let _measurement = QUERY_MEASUREMENT.lock().unwrap();
        let chain = vec![pred_hex.clone(), succ_hex.clone()];
        let latest = measured(
            &store,
            "latest_chat_list_activity_in_chain_tx on 202-row chain",
            2_500,
            || {
                let conn = store.lock().unwrap();
                latest_chat_list_activity_in_chain_tx(&conn, &chain).unwrap()
            },
        );
        assert_eq!(
            latest.map(|m| m.preview.message_id_hex),
            Some("succ-accepted".to_owned())
        );
    }

    // Pruning successor's accepted message must keep predecessor's stale pending
    // send displaced via the durable `chat_activity_anchors` high-water mark,
    // falling back to predecessor's latest accepted message (`pred-0199`).
    app.secure_prune_app_events_before(&succ_hex, 60, LOCAL, &no_mentions)
        .unwrap();
    let after_prune = app
        .refresh_chat_list_row(LOCAL, &succ_hex, &no_mentions)
        .unwrap()
        .expect("chat list row");
    assert_eq!(
        after_prune
            .last_message
            .as_ref()
            .map(|m| m.message_id_hex.as_str()),
        Some("pred-0199")
    );

    // A fresh pending local send on successor (insert_order >= high_water) takes preview head.
    let mut fresh_pending = chat("succ-pending", LOCAL, 500, "fresh pending on succ");
    fresh_pending.group_id_hex = succ_hex.clone();
    fresh_pending.source_message_id_hex = None;
    fresh_pending.source_epoch = None;
    app.record_app_event(&fresh_pending).unwrap();
    let after_fresh = app
        .refresh_chat_list_row(LOCAL, &succ_hex, &no_mentions)
        .unwrap()
        .expect("chat list row");
    assert_eq!(
        after_fresh
            .last_message
            .as_ref()
            .map(|m| m.message_id_hex.as_str()),
        Some("succ-pending")
    );
}

#[test]
fn save_account_projection_delta_and_refresh_dirty_chat_list_rows_skips_untouched_groups() {
    // mdk#4517: delta projection saves refresh only the chat-list rows of the
    // groups in the delta (and zero rows when delta.groups is empty).
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let mut g1 = group();
    g1.group_id_hex = "11".repeat(16);
    g1.profile_name = "Group One".to_owned();
    let mut g2 = group();
    g2.group_id_hex = "22".repeat(16);
    g2.profile_name = "Group Two".to_owned();
    app.save_account_projection_state(
        &StoredAccountState {
            label: "alice".to_owned(),
            seen_events: Vec::new(),
            last_transport_timestamp: Some(10),
            groups: vec![g1.clone(), g2.clone()],
        },
        32,
        MAX_FUTURE_SKEW_SECS,
    )
    .unwrap();
    app.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();

    // Forbid touching g2's chat_list_rows row while saving a delta for g1.
    {
        let conn = store.lock().unwrap();
        conn.execute_batch(&format!(
            "CREATE TEMP TRIGGER forbid_g2_refresh
             BEFORE UPDATE ON chat_list_rows
             WHEN OLD.group_id_hex = '{}'
             BEGIN
                 SELECT RAISE(ABORT, 'untouched group row must not be refreshed');
             END;",
            g2.group_id_hex
        ))
        .unwrap();
    }
    let mut g1_updated = g1.clone();
    g1_updated.archived = true;
    app.save_account_projection_delta_and_refresh_dirty_chat_list_rows(
        &StoredAccountState {
            label: "alice".to_owned(),
            seen_events: Vec::new(),
            last_transport_timestamp: Some(11),
            groups: vec![g1_updated],
        },
        32,
        MAX_FUTURE_SKEW_SECS,
        &[],
        &[],
        LOCAL,
        &no_mentions,
    )
    .unwrap();
    assert!(
        app.chat_list_row(&g1.group_id_hex)
            .unwrap()
            .unwrap()
            .archived
    );
    assert!(
        !app.chat_list_row(&g2.group_id_hex)
            .unwrap()
            .unwrap()
            .archived
    );

    // An empty-group delta must not touch ANY chat_list_rows row.
    {
        let conn = store.lock().unwrap();
        conn.execute_batch(&format!(
            "CREATE TEMP TRIGGER forbid_g1_refresh
             BEFORE UPDATE ON chat_list_rows
             WHEN OLD.group_id_hex = '{}'
             BEGIN
                 SELECT RAISE(ABORT, 'empty-group delta must not refresh chat_list_rows');
             END;",
            g1.group_id_hex
        ))
        .unwrap();
    }
    app.save_account_projection_delta_and_refresh_dirty_chat_list_rows(
        &StoredAccountState {
            label: "alice".to_owned(),
            seen_events: vec!["ev-1".to_owned()],
            last_transport_timestamp: Some(12),
            groups: Vec::new(),
        },
        32,
        MAX_FUTURE_SKEW_SECS,
        &[],
        &[],
        LOCAL,
        &no_mentions,
    )
    .unwrap();
}

#[test]
fn delta_refresh_handles_stitched_predecessors_and_ignores_unrelated_malformed_requests() {
    // mdk#4517:
    // 1. Write-only row materialization during delta saves must not read back
    //    account-wide leave/disband requests, so a malformed request on group B
    //    cannot roll back healthy group A's checkpoint.
    // 2. When a delta contains a stitched ReInit predecessor (inserted post-stitch
    //    or updated post-stitch), its own suppressed chat_list_rows entry must be
    //    materialized so chat_presentation_row_work stays empty and
    //    chat_list_projection_complete_tx remains true.
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;

    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let g1_id = GroupId::new(vec![0xd1; 16]);
    let g2_id = GroupId::new(vec![0xd2; 16]);
    let pred_id = GroupId::new(vec![0xd3; 16]);
    let succ_id = GroupId::new(vec![0xd4; 16]);
    let g1_hex = hex::encode(g1_id.as_slice());
    let g2_hex = hex::encode(g2_id.as_slice());
    let pred_hex = hex::encode(pred_id.as_slice());
    let succ_hex = hex::encode(succ_id.as_slice());

    let mut g1 = group();
    g1.group_id_hex = g1_hex.clone();
    let mut g2 = group();
    g2.group_id_hex = g2_hex.clone();
    let mut succ = group();
    succ.group_id_hex = succ_hex.clone();

    app.save_account_projection_state(
        &StoredAccountState {
            label: "alice".to_owned(),
            seen_events: Vec::new(),
            last_transport_timestamp: Some(10),
            groups: vec![g1.clone(), g2.clone(), succ.clone()],
        },
        32,
        MAX_FUTURE_SKEW_SECS,
    )
    .unwrap();
    app.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();

    // Part 1: corrupt leave request on unrelated g2 must NOT break g1's delta save.
    {
        let conn = store.lock().unwrap();
        for gid in [&g1_id, &g2_id, &pred_id, &succ_id] {
            conn.execute(
                "INSERT INTO cgka_groups(id, epoch, record) VALUES (?1, 1, x'00')",
                params![gid.as_slice()],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO cgka_leave_requests(group_id, record) VALUES (?1, x'ff')",
            params![g2_id.as_slice()],
        )
        .unwrap();
    }
    let mut g1_updated = g1.clone();
    g1_updated.archived = true;
    app.save_account_projection_delta_and_refresh_dirty_chat_list_rows(
        &StoredAccountState {
            label: "alice".to_owned(),
            seen_events: Vec::new(),
            last_transport_timestamp: Some(11),
            groups: vec![g1_updated],
        },
        32,
        MAX_FUTURE_SKEW_SECS,
        &[],
        &[],
        LOCAL,
        &no_mentions,
    )
    .expect("unrelated corrupt leave request must not fail healthy group's delta save");
    {
        let conn = store.lock().unwrap();
        let archived: i64 = conn
            .query_row(
                "SELECT archived FROM chat_list_rows WHERE group_id_hex = ?1",
                params![&g1_hex],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(archived, 1);
    }

    // Remove corrupt leave request before Part 2 (attention_total reads valid state).
    store
        .lock()
        .unwrap()
        .execute("DELETE FROM cgka_leave_requests", [])
        .unwrap();

    // Part 2: stitch pred -> succ BEFORE pred exists in account_groups.
    // Initialize read state on empty succ, record a received message on pred
    // (whose insert trigger skips chat_list_unread_dirty_messages because pred
    // has no account_groups row), then save a delta for succ alone and verify
    // it skips unread reuse so unread_count matches the preview.
    store
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: pred_id,
            successor_group_id: succ_id,
            old_group_epoch: EpochId(1),
            new_ciphersuite: 0x0021,
            authenticated_at: Timestamp(120),
        })
        .unwrap();
    store.stitch_all_pending_reinit_continuity(125).unwrap();

    app.initialize_chat_read_state(LOCAL, &succ_hex, &no_mentions)
        .unwrap();
    app.refresh_chat_list_row(LOCAL, &succ_hex, &no_mentions)
        .unwrap();
    let mut pred_before_account_msg = chat(
        "pred-before-account-row",
        REMOTE,
        130,
        "received on predecessor without account_groups row",
    );
    pred_before_account_msg.group_id_hex = pred_hex.clone();
    app.record_app_event(&pred_before_account_msg).unwrap();
    {
        let conn = store.lock().unwrap();
        let dirty_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM chat_list_unread_dirty_messages
                 WHERE group_id_hex IN (?1, ?2)",
                params![&pred_hex, &succ_hex],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            dirty_count, 0,
            "insert trigger skips dirty marker when predecessor lacks an account_groups row"
        );
    }
    let mut succ_delta = succ.clone();
    succ_delta.profile_name = "Successor Before Pred Row".to_owned();
    app.save_account_projection_delta_and_refresh_dirty_chat_list_rows(
        &StoredAccountState {
            label: "alice".to_owned(),
            seen_events: Vec::new(),
            last_transport_timestamp: Some(11),
            groups: vec![succ_delta],
        },
        32,
        MAX_FUTURE_SKEW_SECS,
        &[],
        &[],
        LOCAL,
        &no_mentions,
    )
    .unwrap();
    let succ_before_pred_row = app
        .chat_list_row(&succ_hex)
        .unwrap()
        .expect("successor row exists before pred account_groups insert");
    assert_eq!(
        succ_before_pred_row
            .last_message
            .as_ref()
            .map(|msg| msg.message_id_hex.as_str()),
        Some("pred-before-account-row")
    );
    assert_eq!(
        succ_before_pred_row.unread_count, 1,
        "delta refresh must skip unread reuse when a stitched hop lacks an account_groups row"
    );
    assert_eq!(
        succ_before_pred_row.first_unread_message_id_hex.as_deref(),
        Some("pred-before-account-row")
    );

    // Part 2b: replaying an already-stitched import edge via
    // `ensure_hidden_reinit_predecessor_for_import` when it creates a missing
    // predecessor row (and again when suppressing a subsequent received message's
    // dirty marker) must invalidate the head's unread readiness so a successor-only
    // delta still counts every received message before any full refresh.
    let imp_pred_id = GroupId::new(vec![0xd7; 16]);
    let imp_succ_id = GroupId::new(vec![0xd8; 16]);
    let imp_pred_hex = hex::encode(imp_pred_id.as_slice());
    let imp_succ_hex = hex::encode(imp_succ_id.as_slice());
    let mut imp_succ = group();
    imp_succ.group_id_hex = imp_succ_hex.clone();
    imp_succ.profile_name = "Import Replay Head".to_owned();
    app.save_account_projection_delta_and_refresh_dirty_chat_list_rows(
        &StoredAccountState {
            label: "alice".to_owned(),
            seen_events: Vec::new(),
            last_transport_timestamp: Some(11),
            groups: vec![imp_succ.clone()],
        },
        32,
        MAX_FUTURE_SKEW_SECS,
        &[],
        &[],
        LOCAL,
        &no_mentions,
    )
    .unwrap();
    store
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: imp_pred_id.clone(),
            successor_group_id: imp_succ_id.clone(),
            old_group_epoch: EpochId(1),
            new_ciphersuite: 0x0021,
            authenticated_at: Timestamp(131),
        })
        .unwrap();
    store.stitch_all_pending_reinit_continuity(132).unwrap();
    app.initialize_chat_read_state(LOCAL, &imp_succ_hex, &no_mentions)
        .unwrap();
    app.refresh_chat_list_row(LOCAL, &imp_succ_hex, &no_mentions)
        .unwrap();

    let mut imp_msg_1 = chat("imp-replay-m1", REMOTE, 133, "before hidden import");
    imp_msg_1.group_id_hex = imp_pred_hex.clone();
    app.record_app_event(&imp_msg_1).unwrap();
    let inserted_again = store
        .ensure_hidden_reinit_predecessor_for_import(&imp_pred_hex, &imp_succ_hex, 1, 0x0021, 134)
        .unwrap();
    assert!(!inserted_again, "edge already existed before import replay");
    imp_succ.profile_name = "Import Replay Head v2".to_owned();
    app.save_account_projection_delta_and_refresh_dirty_chat_list_rows(
        &StoredAccountState {
            label: "alice".to_owned(),
            seen_events: Vec::new(),
            last_transport_timestamp: Some(11),
            groups: vec![imp_succ.clone()],
        },
        32,
        MAX_FUTURE_SKEW_SECS,
        &[],
        &[],
        LOCAL,
        &no_mentions,
    )
    .unwrap();
    let imp_row_1 = app
        .chat_list_row(&imp_succ_hex)
        .unwrap()
        .expect("import replay head row after first replay");
    assert_eq!(imp_row_1.unread_count, 1);
    assert_eq!(
        imp_row_1.first_unread_message_id_hex.as_deref(),
        Some("imp-replay-m1")
    );

    // Record a second received message on `imp_pred` (which now exists in
    // `account_groups`, so the insert trigger writes a dirty marker), then repeat
    // `ensure_hidden_reinit_predecessor_for_import` (which discards that dirty
    // marker) and verify the next successor delta still picks up unread_count = 2.
    let mut imp_msg_2 = chat("imp-replay-m2", REMOTE, 135, "after hidden import");
    imp_msg_2.group_id_hex = imp_pred_hex.clone();
    app.record_app_event(&imp_msg_2).unwrap();
    let inserted_third = store
        .ensure_hidden_reinit_predecessor_for_import(&imp_pred_hex, &imp_succ_hex, 1, 0x0021, 136)
        .unwrap();
    assert!(!inserted_third);
    imp_succ.profile_name = "Import Replay Head v3".to_owned();
    app.save_account_projection_delta_and_refresh_dirty_chat_list_rows(
        &StoredAccountState {
            label: "alice".to_owned(),
            seen_events: Vec::new(),
            last_transport_timestamp: Some(11),
            groups: vec![imp_succ],
        },
        32,
        MAX_FUTURE_SKEW_SECS,
        &[],
        &[],
        LOCAL,
        &no_mentions,
    )
    .unwrap();
    let imp_row_2 = app
        .chat_list_row(&imp_succ_hex)
        .unwrap()
        .expect("import replay head row after second replay");
    assert_eq!(imp_row_2.unread_count, 2);
    assert_eq!(
        imp_row_2.first_unread_message_id_hex.as_deref(),
        Some("imp-replay-m1")
    );

    // Then insert pred via a delta save and later update pred via a second delta save.
    let mut pred = group();
    pred.group_id_hex = pred_hex.clone();
    pred.reinitialized = true;
    app.save_account_projection_delta_and_refresh_dirty_chat_list_rows(
        &StoredAccountState {
            label: "alice".to_owned(),
            seen_events: Vec::new(),
            last_transport_timestamp: Some(12),
            groups: vec![pred.clone()],
        },
        32,
        MAX_FUTURE_SKEW_SECS,
        &[],
        &[],
        LOCAL,
        &no_mentions,
    )
    .unwrap();
    {
        let conn = store.lock().unwrap();
        let pending_work: i64 = conn
            .query_row("SELECT count(*) FROM chat_presentation_row_work", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(
            pending_work, 0,
            "post-stitch predecessor insert must materialize its suppressed row and clear presentation work"
        );
        assert!(
            chat_list_projection_complete_tx(&conn).unwrap(),
            "projection must remain complete after post-stitch predecessor insert"
        );
    }
    app.account_attention_total()
        .expect("attention total must succeed after post-stitch predecessor insert");

    // Updating the stitched predecessor later must also keep projection complete.
    pred.profile_name = "Updated Predecessor Name".to_owned();
    app.save_account_projection_delta_and_refresh_dirty_chat_list_rows(
        &StoredAccountState {
            label: "alice".to_owned(),
            seen_events: Vec::new(),
            last_transport_timestamp: Some(13),
            groups: vec![pred],
        },
        32,
        MAX_FUTURE_SKEW_SECS,
        &[],
        &[],
        LOCAL,
        &no_mentions,
    )
    .unwrap();
    {
        let conn = store.lock().unwrap();
        assert!(
            chat_list_projection_complete_tx(&conn).unwrap(),
            "projection must remain complete after post-stitch predecessor update"
        );
    }

    // Part 3: a two-group ReInit Welcome delta (retiring a ready predecessor
    // with populated unread membership + creating the successor before the
    // continuity edge exists) must reuse the predecessor's stored unread
    // summary instead of deleting and rebuilding `chat_list_unread_messages`.
    let w_pred_id = GroupId::new(vec![0xd5; 16]);
    let w_succ_id = GroupId::new(vec![0xd6; 16]);
    let w_pred_hex = hex::encode(w_pred_id.as_slice());
    let w_succ_hex = hex::encode(w_succ_id.as_slice());
    let mut w_pred = group();
    w_pred.group_id_hex = w_pred_hex.clone();
    let mut w_succ = group();
    w_succ.group_id_hex = w_succ_hex.clone();
    app.save_account_projection_delta_and_refresh_dirty_chat_list_rows(
        &StoredAccountState {
            label: "alice".to_owned(),
            seen_events: Vec::new(),
            last_transport_timestamp: Some(14),
            groups: vec![w_pred.clone()],
        },
        32,
        MAX_FUTURE_SKEW_SECS,
        &[],
        &[],
        LOCAL,
        &no_mentions,
    )
    .unwrap();
    app.initialize_chat_read_state(LOCAL, &w_pred_hex, &no_mentions)
        .unwrap();
    for i in 0..5u64 {
        let mut msg = chat(&format!("w-pred-unread-{i}"), REMOTE, 200 + i, "unread");
        msg.group_id_hex = w_pred_hex.clone();
        app.record_app_event(&msg).unwrap();
    }
    let before_welcome = app
        .refresh_chat_list_row(LOCAL, &w_pred_hex, &no_mentions)
        .unwrap()
        .expect("predecessor chat list row");
    assert_eq!(before_welcome.unread_count, 5);
    {
        let conn = store.lock().unwrap();
        conn.execute_batch(&format!(
            "CREATE TEMP TRIGGER forbid_pred_unread_delete
             BEFORE DELETE ON chat_list_unread_messages
             WHEN OLD.group_id_hex = '{w_pred_hex}'
             BEGIN
                 SELECT RAISE(ABORT, 'delta checkpoint must not delete ready predecessor unread rows');
             END;
             CREATE TEMP TRIGGER forbid_pred_unread_insert
             BEFORE INSERT ON chat_list_unread_messages
             WHEN NEW.group_id_hex = '{w_pred_hex}'
             BEGIN
                 SELECT RAISE(ABORT, 'delta checkpoint must not reinsert ready predecessor unread rows');
             END;"
        ))
        .unwrap();
    }
    w_pred.reinitialized = true;
    app.save_account_projection_delta_and_refresh_dirty_chat_list_rows(
        &StoredAccountState {
            label: "alice".to_owned(),
            seen_events: Vec::new(),
            last_transport_timestamp: Some(15),
            groups: vec![w_pred, w_succ],
        },
        32,
        MAX_FUTURE_SKEW_SECS,
        &[],
        &[],
        LOCAL,
        &no_mentions,
    )
    .expect("two-group welcome delta must reuse ready predecessor unread membership");
    assert_eq!(
        app.chat_list_row(&w_pred_hex)
            .unwrap()
            .expect("predecessor row")
            .unread_count,
        5
    );
    assert!(app.chat_list_row(&w_succ_hex).unwrap().is_some());
}

#[test]
fn imported_history_without_pending_sends_skips_insert_order_preview_scan() {
    // mdk#4517: when a hop has high_water = 0 (e.g. purely imported history)
    // and no pending local sends, preview selection must short-circuit via the
    // preview index instead of walking every `app_events` row in insert_order.
    use crate::base::query_work_test_support::{QUERY_MEASUREMENT, measured};
    let _measurement = QUERY_MEASUREMENT.lock().unwrap();

    let store = setup_store();
    let app = store.app_storage();
    let imported_hex = "e7".repeat(16);
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES (?1, '', 100)",
            params![&imported_hex],
        )
        .unwrap();
    }
    let imported_events: Vec<crate::ImportedAppEvent> = (0..1_000u64)
        .map(|i| crate::ImportedAppEvent {
            message_id_hex: format!("imp-{i:04}"),
            source_epoch: 1,
            sender: REMOTE.to_owned(),
            plaintext: format!("imported {i}"),
            kind: MARMOT_APP_EVENT_KIND_CHAT,
            tags: Vec::new(),
            created_at: 1_000 + i,
            retention: None,
            moderation_grant: None,
            file_keys: Vec::new(),
        })
        .collect();
    app.import_app_events(&imported_hex, &[9; 32], &imported_events, 2_000)
        .unwrap();

    let latest = measured(
        &store,
        "preview selection on 1,000 imported rows with high_water=0",
        2_500,
        || {
            let conn = store.lock().unwrap();
            latest_chat_list_activity_for_hop_with_high_water_tx(&conn, &imported_hex, 0).unwrap()
        },
    );
    assert_eq!(
        latest.map(|(_, msg)| msg.preview.message_id_hex),
        Some("imp-0999".to_owned())
    );

    // When an imported-only predecessor is stitched under a successor that has
    // newer accepted activity, `chain_accepted_activity_insert_order_high_water_tx`
    // must skip scanning the predecessor's imported rows once the successor raises
    // `high_water` above the predecessor's `MAX(insert_order)`.
    let succ_hex = "e8".repeat(16);
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES (?1, '', 200)",
            params![&succ_hex],
        )
        .unwrap();
    }
    let mut live = chat("succ-live", REMOTE, 3_000, "live after import");
    live.group_id_hex = succ_hex.clone();
    live.source_epoch = Some(1);
    app.record_app_event(&live).unwrap();
    let chain = vec![imported_hex.clone(), succ_hex];
    let expected_high_water: i64 = {
        let conn = store.lock().unwrap();
        conn.query_row(
            "SELECT insert_order FROM app_events
             WHERE group_id_hex = ?1 AND message_id_hex = 'succ-live'",
            params![&chain[1]],
            |row| row.get(0),
        )
        .unwrap()
    };
    let chain_high_water = measured(
        &store,
        "chain high_water with 1,000-row imported-only predecessor and live successor",
        500,
        || {
            let conn = store.lock().unwrap();
            chain_accepted_activity_insert_order_high_water_tx(&conn, &chain).unwrap()
        },
    );
    assert_eq!(chain_high_water, expected_high_water);

    // Importing one more message into the predecessor after the live successor
    // raises the predecessor's `MAX(insert_order)` above `high_water`; the
    // `insert_order > ?2` bound must stop the index scan at `high_water`
    // instead of walking all 1,000 older imported rows.
    let late_import = [crate::ImportedAppEvent {
        message_id_hex: "imp-late".to_owned(),
        source_epoch: 1,
        sender: REMOTE.to_owned(),
        plaintext: "late import".to_owned(),
        kind: MARMOT_APP_EVENT_KIND_CHAT,
        tags: Vec::new(),
        created_at: 2_500,
        retention: None,
        moderation_grant: None,
        file_keys: Vec::new(),
    }];
    app.import_app_events(&imported_hex, &[10; 32], &late_import, 3_500)
        .unwrap();
    let late_import_high_water = measured(
        &store,
        "chain high_water with late predecessor import above successor high_water",
        600,
        || {
            let conn = store.lock().unwrap();
            chain_accepted_activity_insert_order_high_water_tx(&conn, &chain).unwrap()
        },
    );
    assert_eq!(late_import_high_water, expected_high_water);

    // Pre-stitch single-hop delta materialization must also bound by the stored
    // activity anchor and pass `high_water` once into preview selection (both
    // with and without a pending local send), so an invalidated accepted anchor
    // followed by a late import never scans the 1,000 older imported rows.
    let single_hex = "e9".repeat(16);
    let mut single_group = group();
    single_group.group_id_hex = single_hex.clone();
    app.save_account_projection_delta_and_refresh_dirty_chat_list_rows(
        &StoredAccountState {
            label: "alice".to_owned(),
            seen_events: Vec::new(),
            last_transport_timestamp: Some(1),
            groups: vec![single_group.clone()],
        },
        32,
        MAX_FUTURE_SKEW_SECS,
        &[],
        &[],
        LOCAL,
        &no_mentions,
    )
    .unwrap();
    app.import_app_events(&single_hex, &[11; 32], &imported_events, 2_000)
        .unwrap();
    let mut anchor_msg = chat("single-live", REMOTE, 3_000, "live anchor");
    anchor_msg.group_id_hex = single_hex.clone();
    anchor_msg.source_epoch = Some(1);
    app.record_app_event(&anchor_msg).unwrap();
    app.refresh_chat_list_row(LOCAL, &single_hex, &no_mentions)
        .unwrap();
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "UPDATE message_timeline SET invalidation_status = 'withdrawn'
             WHERE group_id_hex = ?1 AND message_id_hex = 'single-live'",
            params![&single_hex],
        )
        .unwrap();
        conn.execute(
            "DELETE FROM chat_list_unread_dirty_messages WHERE group_id_hex = ?1",
            params![&single_hex],
        )
        .unwrap();
    }
    let single_late_import = [crate::ImportedAppEvent {
        message_id_hex: "single-imp-late".to_owned(),
        source_epoch: 1,
        sender: REMOTE.to_owned(),
        plaintext: "late single import".to_owned(),
        kind: MARMOT_APP_EVENT_KIND_CHAT,
        tags: Vec::new(),
        created_at: 2_500,
        retention: None,
        moderation_grant: None,
        file_keys: Vec::new(),
    }];
    app.import_app_events(&single_hex, &[12; 32], &single_late_import, 3_500)
        .unwrap();
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "DELETE FROM chat_list_unread_dirty_messages WHERE group_id_hex = ?1",
            params![&single_hex],
        )
        .unwrap();
    }
    single_group.reinitialized = true;
    measured(
        &store,
        "pre-stitch single-hop delta checkpoint with 1,000 imported rows + anchor + late import (no pending send)",
        4_500,
        || {
            app.save_account_projection_delta_and_refresh_dirty_chat_list_rows(
                &StoredAccountState {
                    label: "alice".to_owned(),
                    seen_events: Vec::new(),
                    last_transport_timestamp: Some(2),
                    groups: vec![single_group.clone()],
                },
                32,
                MAX_FUTURE_SKEW_SECS,
                &[],
                &[],
                LOCAL,
                &no_mentions,
            )
            .unwrap();
        },
    );
    assert_eq!(
        app.chat_list_row(&single_hex)
            .unwrap()
            .expect("single row")
            .last_message
            .as_ref()
            .map(|msg| msg.message_id_hex.as_str()),
        Some("single-imp-late")
    );

    // Repeat with a pending local send inserted above the anchor so the
    // pending-send preview branch is exercised under the same bounded budget.
    let mut pending_send = chat("single-pending", LOCAL, 4_000, "pending send");
    pending_send.group_id_hex = single_hex.clone();
    pending_send.direction = "sent".to_owned();
    pending_send.source_message_id_hex = None;
    pending_send.source_epoch = None;
    app.record_app_event(&pending_send).unwrap();
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "DELETE FROM chat_list_unread_dirty_messages WHERE group_id_hex = ?1",
            params![&single_hex],
        )
        .unwrap();
    }
    measured(
        &store,
        "pre-stitch single-hop delta checkpoint with 1,000 imported rows + anchor + late import + pending send",
        5_000,
        || {
            app.save_account_projection_delta_and_refresh_dirty_chat_list_rows(
                &StoredAccountState {
                    label: "alice".to_owned(),
                    seen_events: Vec::new(),
                    last_transport_timestamp: Some(3),
                    groups: vec![single_group.clone()],
                },
                32,
                MAX_FUTURE_SKEW_SECS,
                &[],
                &[],
                LOCAL,
                &no_mentions,
            )
            .unwrap();
        },
    );
    assert_eq!(
        app.chat_list_row(&single_hex)
            .unwrap()
            .expect("single row with pending send")
            .last_message
            .as_ref()
            .map(|msg| msg.message_id_hex.as_str()),
        Some("single-pending")
    );
}

#[test]
fn delta_refresh_rebuilds_unread_when_group_system_eligibility_flips() {
    // mdk#4517:
    // 1. `chat_list_activity_filter_sql` must correlate `account_groups` to
    //    `message_timeline.group_id_hex` so an unrelated named group B never
    //    makes `kind = 1210` unread-eligible in unnamed 2-member chat A.
    // 2. `save_account_projection` invalidates `chat_list_unread_ready_groups`
    //    on the resolved ReInit head whenever `kind = 1210` eligibility flips,
    //    covering direct delta refreshes (all four transitions), stitched
    //    predecessor updates, and two-save interleavings where an earlier save
    //    flipped eligibility without refreshing the group's chat_list_row.
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;

    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let gid_hex = "e8".repeat(16);
    let other_named_hex = "e9".repeat(16);
    let mut base = group();
    base.group_id_hex = gid_hex.clone();
    base.profile_name = String::new();
    base.member_count = Some(2);
    let mut other_named = group();
    other_named.group_id_hex = other_named_hex.clone();
    other_named.profile_name = "Unrelated Named Chat".to_owned();
    other_named.member_count = Some(5);

    app.save_account_projection_state(
        &StoredAccountState {
            label: "alice".to_owned(),
            seen_events: Vec::new(),
            last_transport_timestamp: Some(10),
            groups: vec![base.clone(), other_named.clone()],
        },
        32,
        MAX_FUTURE_SKEW_SECS,
    )
    .unwrap();
    app.initialize_chat_read_state(LOCAL, &gid_hex, &no_mentions)
        .unwrap();
    let mut sys = group_system(
        "sys-admin-added",
        REMOTE,
        200,
        GROUP_SYSTEM_TYPE_ADMIN_ADDED,
        "role changed",
    );
    sys.group_id_hex = gid_hex.clone();
    app.record_app_event(&sys).unwrap();
    app.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();

    let unread_ids = |group_hex: &str| -> Vec<String> {
        let conn = store.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT message_id_hex FROM chat_list_unread_messages
                 WHERE group_id_hex = ?1 ORDER BY message_id_hex",
            )
            .unwrap();
        stmt.query_map(params![group_hex], |row| row.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };

    // Initially unnamed 2-member chat A must have 0 unread even though
    // unrelated named chat B exists in `account_groups`.
    assert_eq!(
        app.chat_list_row(&gid_hex).unwrap().unwrap().unread_count,
        0
    );
    assert!(unread_ids(&gid_hex).is_empty());

    let transitions = [
        ("unnamed 2-member -> named 2-member", "Team", Some(2), 1u64),
        ("named 2-member -> unnamed 2-member", "", Some(2), 0u64),
        ("unnamed 2-member -> unnamed 3-member", "", Some(3), 1u64),
        ("unnamed 3-member -> unnamed 2-member", "", Some(2), 0u64),
    ];
    for (step, (label, name, count, expected_unread)) in transitions.into_iter().enumerate() {
        let mut next = base.clone();
        next.profile_name = name.to_owned();
        next.member_count = count;
        app.save_account_projection_delta_and_refresh_dirty_chat_list_rows(
            &StoredAccountState {
                label: "alice".to_owned(),
                seen_events: Vec::new(),
                last_transport_timestamp: Some(20 + step as u64),
                groups: vec![next],
            },
            32,
            MAX_FUTURE_SKEW_SECS,
            &[],
            &[],
            LOCAL,
            &no_mentions,
        )
        .unwrap();
        let after_delta = app.chat_list_row(&gid_hex).unwrap().unwrap();
        let delta_unread_ids = unread_ids(&gid_hex);
        assert_eq!(after_delta.unread_count, expected_unread, "{label}");
        let expected_first = (expected_unread > 0).then_some("sys-admin-added");
        assert_eq!(
            after_delta.first_unread_message_id_hex.as_deref(),
            expected_first,
            "{label}"
        );

        let rebuilt = app
            .refresh_chat_list_row(LOCAL, &gid_hex, &no_mentions)
            .unwrap()
            .unwrap();
        assert_eq!(after_delta.unread_count, rebuilt.unread_count, "{label}");
        assert_eq!(
            after_delta.first_unread_message_id_hex, rebuilt.first_unread_message_id_hex,
            "{label}"
        );
        assert_eq!(delta_unread_ids, unread_ids(&gid_hex), "{label}");
    }

    // Two-save interleaving: save 1 flips A's eligibility while only refreshing
    // unrelated B (like `save_state_delta_and_refresh_created_chat_list_row`);
    // save 2 touches A with an archive flag via delta refresh without changing
    // eligibility. A must still rebuild unread (not bake in stale unread = 0).
    let mut named_a = base.clone();
    named_a.profile_name = "Team Interleaved".to_owned();
    app.save_account_projection_delta_and_refresh_chat_list_row(
        &StoredAccountState {
            label: "alice".to_owned(),
            seen_events: Vec::new(),
            last_transport_timestamp: Some(30),
            groups: vec![named_a.clone(), other_named.clone()],
        },
        32,
        MAX_FUTURE_SKEW_SECS,
        &[],
        &[],
        LOCAL,
        &other_named_hex,
        &no_mentions,
    )
    .unwrap();
    let mut archived_a = named_a;
    archived_a.archived = true;
    app.save_account_projection_delta_and_refresh_dirty_chat_list_rows(
        &StoredAccountState {
            label: "alice".to_owned(),
            seen_events: Vec::new(),
            last_transport_timestamp: Some(31),
            groups: vec![archived_a],
        },
        32,
        MAX_FUTURE_SKEW_SECS,
        &[],
        &[],
        LOCAL,
        &no_mentions,
    )
    .unwrap();
    // Read immediately after the second delta (without `ensure_chat_list_rows`)
    // so this verifies the inline refresh rather than a fallback full rebuild.
    let after_interleave = app.chat_list_row(&gid_hex).unwrap().unwrap();
    assert!(after_interleave.archived);
    assert_eq!(
        after_interleave.unread_count, 1,
        "prior eligibility flip must invalidate unread readiness across subsequent delta saves"
    );
    assert_eq!(
        after_interleave.first_unread_message_id_hex.as_deref(),
        Some("sys-admin-added")
    );
    assert_eq!(unread_ids(&gid_hex), vec!["sys-admin-added".to_owned()]);

    // Stitched predecessor eligibility flip: a kind=1210 event on a stitched
    // predecessor updates the head's unread count when the predecessor flips.
    let pred_id = GroupId::new(vec![0xea; 16]);
    let succ_id = GroupId::new(vec![0xeb; 16]);
    let pred_hex = hex::encode(pred_id.as_slice());
    let succ_hex = hex::encode(succ_id.as_slice());
    let mut pred_g = group();
    pred_g.group_id_hex = pred_hex.clone();
    pred_g.profile_name = String::new();
    pred_g.member_count = Some(2);
    let mut succ_g = group();
    succ_g.group_id_hex = succ_hex.clone();
    succ_g.profile_name = String::new();
    succ_g.member_count = Some(2);
    app.save_account_projection_delta_and_refresh_dirty_chat_list_rows(
        &StoredAccountState {
            label: "alice".to_owned(),
            seen_events: Vec::new(),
            last_transport_timestamp: Some(40),
            groups: vec![pred_g.clone(), succ_g],
        },
        32,
        MAX_FUTURE_SKEW_SECS,
        &[],
        &[],
        LOCAL,
        &no_mentions,
    )
    .unwrap();
    {
        let conn = store.lock().unwrap();
        for gid in [&pred_id, &succ_id] {
            conn.execute(
                "INSERT INTO cgka_groups(id, epoch, record) VALUES (?1, 1, x'00')",
                params![gid.as_slice()],
            )
            .unwrap();
        }
    }
    store
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: pred_id,
            successor_group_id: succ_id,
            old_group_epoch: EpochId(1),
            new_ciphersuite: 0x0021,
            authenticated_at: Timestamp(120),
        })
        .unwrap();
    store.stitch_all_pending_reinit_continuity(125).unwrap();
    app.initialize_chat_read_state(LOCAL, &succ_hex, &no_mentions)
        .unwrap();
    let mut pred_sys = group_system(
        "pred-sys-admin",
        REMOTE,
        250,
        GROUP_SYSTEM_TYPE_ADMIN_ADDED,
        "role changed on pred",
    );
    pred_sys.group_id_hex = pred_hex.clone();
    app.record_app_event(&pred_sys).unwrap();
    app.refresh_chat_list_row(LOCAL, &succ_hex, &no_mentions)
        .unwrap();
    assert_eq!(
        app.chat_list_row(&succ_hex).unwrap().unwrap().unread_count,
        0
    );

    pred_g.member_count = Some(3);
    app.save_account_projection_delta_and_refresh_dirty_chat_list_rows(
        &StoredAccountState {
            label: "alice".to_owned(),
            seen_events: Vec::new(),
            last_transport_timestamp: Some(41),
            groups: vec![pred_g],
        },
        32,
        MAX_FUTURE_SKEW_SECS,
        &[],
        &[],
        LOCAL,
        &no_mentions,
    )
    .unwrap();
    assert_eq!(
        app.chat_list_row(&succ_hex).unwrap().unwrap().unread_count,
        1,
        "stitched predecessor eligibility flip must rebuild head unread membership"
    );
    assert_eq!(unread_ids(&succ_hex), vec!["pred-sys-admin".to_owned()]);
}
