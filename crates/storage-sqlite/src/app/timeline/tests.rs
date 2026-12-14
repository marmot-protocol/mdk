use super::*;
#[cfg(test)]
use crate::SqliteAccountStorage;

#[test]
fn modifier_lookup_bounds() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static LOOKUPS: AtomicUsize = AtomicUsize::new(0);
    let store = SqliteAccountStorage::in_memory().unwrap();
    cgka_traits::StorageProvider::with_transaction(&store, |store| {
        for index in 0..1_000 {
            store.app_storage().record_app_event(&chat(
                &format!("history-{index}"),
                "alice",
                index,
                "history",
            ))?;
            store.app_storage().record_app_event(&reaction(
                &format!("reaction-{index}"),
                "bob",
                &format!("history-{index}"),
                index,
                "+",
            ))?;
        }
        store
            .app_storage()
            .record_app_event(&reaction("earlier", "carol", "history-0", 0, "+"))?;
        Ok::<_, cgka_traits::StorageError>(())
    })
    .unwrap();
    let mut conn = store.lock().unwrap();
    conn.flush_prepared_statement_cache();
    conn.trace_v2(
        TraceEventCodes::SQLITE_TRACE_PROFILE,
        Some(|event: TraceEvent<'_>| {
            if let TraceEvent::Profile(stmt, _) = event
                && stmt.sql().contains("FROM message_modifier_edges AS edges")
            {
                assert!(stmt.get_status(rusqlite::StatementStatus::VmStep) < 512);
                LOOKUPS.fetch_add(1, Ordering::Relaxed);
            }
        }),
    )
    .unwrap();
    for target in ["missing", "history-0"] {
        for kind in [
            MARMOT_APP_EVENT_KIND_REACTION,
            MARMOT_APP_EVENT_KIND_DELETE,
            MARMOT_APP_EVENT_KIND_EDIT,
        ] {
            let events =
                app_events_targeting_message_chain_tx(&conn, &["11".repeat(32)], kind, target)
                    .unwrap();
            let ids = events
                .iter()
                .map(|event| event.message_id_hex.as_str())
                .collect::<Vec<_>>();
            if target == "history-0" && kind == MARMOT_APP_EVENT_KIND_REACTION {
                assert_eq!(ids, ["earlier", "reaction-0"]);
            } else {
                assert!(ids.is_empty());
            }
        }
    }
    conn.trace_v2(TraceEventCodes::empty(), None::<fn(TraceEvent<'_>)>)
        .unwrap();
    assert_eq!(LOOKUPS.load(Ordering::Relaxed), 6);
}

#[test]
fn modifier_lookups_reuse_their_compiled_statements() {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::sync::atomic::{AtomicUsize, Ordering};

    // A kind bound as a parameter is compared with the partial index
    // `content_report_labels`, so every rebind recompiled the statement.
    static TARGETED: AtomicUsize = AtomicUsize::new(0);
    static DELETED_REACTIONS: AtomicUsize = AtomicUsize::new(0);
    static POLL_VOTES: AtomicUsize = AtomicUsize::new(0);
    static REPREPARES: AtomicUsize = AtomicUsize::new(0);
    let store = SqliteAccountStorage::in_memory().unwrap();
    store
        .lock()
        .unwrap()
        .trace_v2(
            TraceEventCodes::SQLITE_TRACE_PROFILE,
            Some(|event: TraceEvent<'_>| {
                if let TraceEvent::Profile(stmt, _) = event
                    && stmt.sql().contains("FROM message_modifier_edges AS edges")
                {
                    let sql = stmt.sql();
                    let counter = if sql.contains("voter_rank") {
                        &POLL_VOTES
                    } else if sql.contains("edges.target_message_id_hex IN") {
                        &DELETED_REACTIONS
                    } else {
                        &TARGETED
                    };
                    counter.fetch_add(1, Ordering::Relaxed);
                    REPREPARES.fetch_add(
                        stmt.get_status(rusqlite::StatementStatus::RePrepare) as usize,
                        Ordering::Relaxed,
                    );
                }
            }),
        )
        .unwrap();
    let app = store.app_storage();
    for index in 0..3u64 {
        let at = 100 * (index + 1);
        let id = |offset: u64| format!("{:064x}", 16 * index + offset);
        app.record_app_event(&chat(&id(1), "alice", at, "hello"))
            .unwrap();
        app.record_app_event(&reaction(&id(2), "bob", &id(1), at + 1, "+"))
            .unwrap();
        app.record_app_event(&delete(&id(3), "bob", &id(2), at + 2))
            .unwrap();
        app.record_app_event(&poll(&id(4), "alice", at + 3))
            .unwrap();
        app.record_app_event(&poll_response(
            &id(5),
            "bob",
            &id(4),
            at + 4,
            "0",
            "received",
        ))
        .unwrap();
    }
    store
        .lock()
        .unwrap()
        .trace_v2(TraceEventCodes::empty(), None::<fn(TraceEvent<'_>)>)
        .unwrap();

    assert!(TARGETED.load(Ordering::Relaxed) > 3);
    assert!(DELETED_REACTIONS.load(Ordering::Relaxed) > 3);
    assert!(POLL_VOTES.load(Ordering::Relaxed) > 3);
    assert_eq!(REPREPARES.load(Ordering::Relaxed), 0);
}

#[test]
fn poll_vote_pages_preserve_active_and_cached_statements() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    for index in 0..3u64 {
        let at = 100 * (index + 1);
        let poll_id = format!("{:064x}", 16 * index + 4);
        app.record_app_event(&poll(&poll_id, "alice", at + 3))
            .unwrap();
        app.record_app_event(&poll_response(
            &format!("{:064x}", 16 * index + 5),
            "bob",
            &poll_id,
            at + 4,
            "0",
            "received",
        ))
        .unwrap();
    }
    {
        let conn = store.lock().unwrap();
        let mut unrelated = conn
            .prepare_cached("SELECT count(*) FROM app_events")
            .unwrap();
        let before: i64 = unrelated.query_row([], |row| row.get(0)).unwrap();
        let mut active = conn.prepare("SELECT 1 UNION ALL SELECT 2").unwrap();
        let mut active_rows = active.query([]).unwrap();
        assert_eq!(
            active_rows
                .next()
                .unwrap()
                .unwrap()
                .get::<_, i64>(0)
                .unwrap(),
            1
        );
        for index in 0..3u64 {
            let poll_id = format!("{:064x}", 16 * index + 4);
            let message = visible_timeline_record(&conn, &"11".repeat(32), &poll_id)
                .unwrap()
                .unwrap();
            let page = poll_votes_page(&conn, &message, None, 2).unwrap();
            assert_eq!(page.votes.len(), 1);
            assert_eq!(page.votes[0].voter, "bob");
            assert_eq!(page.votes[0].voted_at, 100 * (index + 1) + 4);
        }
        assert_eq!(
            active_rows
                .next()
                .unwrap()
                .unwrap()
                .get::<_, i64>(0)
                .unwrap(),
            2
        );
        assert_eq!(
            unrelated.query_row([], |row| row.get::<_, i64>(0)).unwrap(),
            before
        );
        assert_eq!(
            unrelated.get_status(rusqlite::StatementStatus::RePrepare),
            0
        );
    }
}

fn no_mentions(_plaintext: &str, _tags: &[Vec<String>]) -> bool {
    false
}

fn chat(id: &str, sender: &str, at: u64, plaintext: &str) -> StoredAppEvent {
    StoredAppEvent {
        group_id_hex: "11".repeat(32),
        message_id_hex: id.to_owned(),
        source_message_id_hex: Some(format!("source-{id}")),
        source_epoch: None,
        direction: "received".to_owned(),
        sender: sender.to_owned(),
        plaintext: plaintext.to_owned(),
        kind: MARMOT_APP_EVENT_KIND_CHAT,
        tags: Vec::new(),
        recorded_at: at,
        received_at: at,
        origin_commit_id: None,
        moderation_grant: false,
    }
}

fn reaction(id: &str, sender: &str, target: &str, at: u64, emoji: &str) -> StoredAppEvent {
    StoredAppEvent {
        group_id_hex: "11".repeat(32),
        message_id_hex: id.to_owned(),
        source_message_id_hex: Some(format!("source-{id}")),
        source_epoch: None,
        direction: "received".to_owned(),
        sender: sender.to_owned(),
        plaintext: emoji.to_owned(),
        kind: MARMOT_APP_EVENT_KIND_REACTION,
        tags: vec![vec![EVENT_REF_TAG.to_owned(), target.to_owned()]],
        recorded_at: at,
        received_at: at,
        origin_commit_id: None,
        moderation_grant: false,
    }
}

fn poll(id: &str, sender: &str, at: u64) -> StoredAppEvent {
    StoredAppEvent {
        group_id_hex: "11".repeat(32),
        message_id_hex: id.to_owned(),
        source_message_id_hex: Some(format!("source-{id}")),
        source_epoch: Some(1),
        direction: "received".to_owned(),
        sender: sender.to_owned(),
        plaintext: "Drink?".to_owned(),
        kind: MARMOT_APP_EVENT_KIND_POLL,
        tags: cgka_traits::poll_tags(
            at,
            "Drink?",
            &["Tea".to_owned(), "Coffee".to_owned()],
            cgka_traits::PollType::SingleChoice,
            Some(at + 100),
        )
        .unwrap(),
        recorded_at: at,
        received_at: at,
        origin_commit_id: None,
        moderation_grant: false,
    }
}

fn poll_response(
    id: &str,
    sender: &str,
    target: &str,
    at: u64,
    option: &str,
    direction: &str,
) -> StoredAppEvent {
    poll_response_options(id, sender, target, at, &[option], direction)
}

fn poll_response_options(
    id: &str,
    sender: &str,
    target: &str,
    at: u64,
    options: &[&str],
    direction: &str,
) -> StoredAppEvent {
    StoredAppEvent {
        group_id_hex: "11".repeat(32),
        message_id_hex: id.to_owned(),
        source_message_id_hex: Some(format!("source-{id}")),
        source_epoch: Some(1),
        direction: direction.to_owned(),
        sender: sender.to_owned(),
        plaintext: String::new(),
        kind: MARMOT_APP_EVENT_KIND_POLL_RESPONSE,
        tags: cgka_traits::poll_response_tags(
            target,
            &options
                .iter()
                .map(|option| (*option).to_owned())
                .collect::<Vec<_>>(),
        )
        .unwrap(),
        recorded_at: at,
        received_at: at,
        origin_commit_id: None,
        moderation_grant: false,
    }
}

#[test]
fn polls_fold_latest_response_and_delete_falls_back_deterministically() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .ensure_account_projection_with_identity("local", "alice")
        .unwrap();
    let poll_id = "22".repeat(32);
    let older = "33".repeat(32);
    let newer = "44".repeat(32);
    let local = "55".repeat(32);
    store
        .record_app_event(&poll(&poll_id, "creator", 100))
        .unwrap();
    store
        .record_app_event(&poll_response(
            &older, "bob", &poll_id, 150, "0", "received",
        ))
        .unwrap();
    store
        .record_app_event(&poll_response(
            &newer, "bob", &poll_id, 150, "1", "received",
        ))
        .unwrap();
    store
        .record_app_event(&poll_response(&local, "alice", &poll_id, 160, "0", "sent"))
        .unwrap();

    let projected = store
        .timeline_message(&"11".repeat(32), &poll_id)
        .unwrap()
        .unwrap()
        .poll
        .unwrap();
    assert_eq!(projected.participants, 2);
    assert!(!projected.open);
    assert_eq!(projected.local_selection, ["0"]);
    assert_eq!(
        projected
            .options
            .iter()
            .map(|option| option.votes)
            .collect::<Vec<_>>(),
        [1, 1]
    );

    store
        .record_app_event(&delete(&"66".repeat(32), "bob", &newer, 170))
        .unwrap();
    let projected = store
        .timeline_message(&"11".repeat(32), &poll_id)
        .unwrap()
        .unwrap()
        .poll
        .unwrap();
    assert_eq!(
        projected
            .options
            .iter()
            .map(|option| option.votes)
            .collect::<Vec<_>>(),
        [2, 0]
    );
}

#[test]
fn poll_withdrawal_survives_replay() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .ensure_account_projection_with_identity("local", "alice")
        .unwrap();
    let group = "11".repeat(32);
    let poll_id = "22".repeat(32);
    store
        .record_app_event(&poll(&poll_id, "creator", 100))
        .unwrap();
    let alice = poll_response(&"ff".repeat(32), "alice", &poll_id, 150, "1", "sent");
    let bob = poll_response(&"ee".repeat(32), "bob", &poll_id, 150, "0", "received");
    store.record_app_event(&bob).unwrap();

    let mut withdrawal = alice.clone();
    withdrawal.message_id_hex = "44".repeat(32);
    withdrawal.source_message_id_hex = Some("withdrawal".into());
    withdrawal.tags = vec![
        vec!["e".into(), poll_id.clone()],
        vec!["marmot-poll-revision".into(), "1".into()],
    ];
    store.record_app_event(&withdrawal).unwrap();
    store.record_app_event(&alice).unwrap();
    store.record_app_event(&withdrawal).unwrap();

    store.rebuild_message_timeline_for_group(&group).unwrap();
    let projected = store
        .timeline_message(&group, &poll_id)
        .unwrap()
        .unwrap()
        .poll
        .unwrap();
    assert!(projected.local_selection.is_empty());
    assert_eq!(projected.participants, 1);
    assert_eq!(
        [projected.options[0].votes, projected.options[1].votes],
        [1, 0]
    );
    let votes = store.poll_votes(&group, &poll_id, None, 100).unwrap().votes;
    assert_eq!(votes.len(), 1);
    assert_eq!(votes[0].voter, "bob");

    let mut revote = alice;
    revote.message_id_hex = "33".repeat(32);
    revote.source_message_id_hex = Some("revote".into());
    revote
        .tags
        .insert(1, vec!["marmot-poll-revision".into(), "2".into()]);
    store.record_app_event(&revote).unwrap();

    // A newer timestamp after the deadline must not clear the revote.
    withdrawal.message_id_hex = "55".repeat(32);
    withdrawal.source_message_id_hex = Some("late-withdrawal".into());
    withdrawal.recorded_at = 201;
    store.record_app_event(&withdrawal).unwrap();
    let projected = store
        .timeline_message(&group, &poll_id)
        .unwrap()
        .unwrap()
        .poll
        .unwrap();
    assert_eq!(projected.local_selection, ["1"]);
    assert_eq!(projected.participants, 2);
    assert_eq!(
        [projected.options[0].votes, projected.options[1].votes],
        [1, 1]
    );
}

#[test]
fn poll_reply_survives_rebuild() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let group = "11".repeat(32);
    let parent_id = "21".repeat(32);
    let poll_id = "22".repeat(32);
    store
        .record_app_event(&chat(&parent_id, "alice", 90, "Choose a drink"))
        .unwrap();
    let mut event = poll(&poll_id, "creator", 100);
    event.tags.push(vec!["e".to_owned(), parent_id.clone()]);
    event.tags.push(vec![
        "imeta".into(),
        "url https://example.com/poll.png".into(),
    ]);

    let update = store.record_app_event(&event).unwrap();
    assert_eq!(update.messages.len(), 1);
    let projected = &update.messages[0];
    assert_eq!(
        projected.reply_to_message_id_hex.as_deref(),
        Some(parent_id.as_str())
    );
    let preview = projected
        .reply_preview
        .as_ref()
        .expect("poll reply preview");
    assert_eq!(preview.message_id_hex, parent_id);
    assert_eq!(preview.sender, "alice");
    assert_eq!(preview.plaintext, "Choose a drink");

    store
        .record_app_event(&poll_response(
            &"33".repeat(32),
            "bob",
            &poll_id,
            150,
            "1",
            "received",
        ))
        .unwrap();
    for rebuild in [false, true] {
        if rebuild {
            store.rebuild_message_timeline_for_group(&group).unwrap();
        }
        let projected = store.timeline_message(&group, &poll_id).unwrap().unwrap();
        assert_eq!(projected.kind, MARMOT_APP_EVENT_KIND_POLL);
        assert!(projected.media.is_none());
        assert_eq!(
            projected.reply_to_message_id_hex.as_deref(),
            Some(parent_id.as_str())
        );
        let preview = projected
            .reply_preview
            .as_ref()
            .expect("poll reply preview");
        assert_eq!(preview.message_id_hex, parent_id);
        assert_eq!(preview.sender, "alice");
        assert_eq!(preview.plaintext, "Choose a drink");
        let poll = projected.poll.as_ref().expect("poll projection");
        assert_eq!(poll.participants, 1);
        assert_eq!(
            poll.options
                .iter()
                .map(|option| option.votes)
                .collect::<Vec<_>>(),
            [0, 1]
        );
        assert_eq!(list(&store).len(), 2);
    }
}

#[test]
fn poll_votes_list_each_effective_selection_and_match_the_tally() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .ensure_account_projection_with_identity("local", "alice")
        .unwrap();
    let group = "11".repeat(32);
    let poll_id = "22".repeat(32);
    store
        .record_app_event(&poll(&poll_id, "creator", 100))
        .unwrap();
    for (id, sender, at, option, direction) in [
        ("31", "bob", 150, "0", "received"),
        ("32", "bob", 160, "1", "received"),
        ("33", "alice", 120, "0", "sent"),
        // Unknown option and post-deadline responses never count.
        ("34", "carol", 170, "7", "received"),
        ("35", "dave", 250, "0", "received"),
        ("36", "erin", 130, "1", "received"),
    ] {
        store
            .record_app_event(&poll_response(
                &id.repeat(32),
                sender,
                &poll_id,
                at,
                option,
                direction,
            ))
            .unwrap();
    }
    store
        .record_app_event(&delete(&"37".repeat(32), "erin", &"36".repeat(32), 140))
        .unwrap();

    let expected = vec![
        cgka_traits::PollVote {
            voter: "alice".into(),
            option_ids: vec!["0".into()],
            voted_at: 120,
        },
        cgka_traits::PollVote {
            voter: "bob".into(),
            option_ids: vec!["1".into()],
            voted_at: 160,
        },
    ];
    let assert_matches_tally = |votes: &[cgka_traits::PollVote]| {
        let projected = store
            .timeline_message(&group, &poll_id)
            .unwrap()
            .unwrap()
            .poll
            .unwrap();
        assert_eq!(votes.len() as u64, projected.participants);
        for option in &projected.options {
            let voters = votes
                .iter()
                .filter(|vote| vote.option_ids.contains(&option.id))
                .count() as u64;
            assert_eq!(voters, option.votes, "option {}", option.id);
        }
    };
    let votes = store.poll_votes(&group, &poll_id, None, 100).unwrap().votes;
    assert_eq!(votes, expected);
    assert_matches_tally(&votes);

    // A personal block hides nothing here: the tally still counts the
    // blocked voter, so the per-voter read keeps them too.
    let block = |event_id: &str, at: u64, keys: &[&str]| {
        let list = crate::StoredBlockList {
            event_id: event_id.into(),
            event_created_at: at,
            ..Default::default()
        };
        let keys = keys
            .iter()
            .map(|key| ((*key).to_owned(), true))
            .collect::<Vec<_>>();
        store
            .adopt_block_list(&list, &keys, at as i64, "local", &no_mentions)
            .unwrap();
    };
    block("block-bob", 10, &["bob"]);
    let votes = store.poll_votes(&group, &poll_id, None, 100).unwrap().votes;
    assert_eq!(votes, expected);
    assert_matches_tally(&votes);

    // Polls the timeline would not show have no votes to read.
    assert!(
        store
            .poll_votes(&group, &"99".repeat(32), None, 100)
            .unwrap()
            .votes
            .is_empty()
    );
    assert!(
        store
            .poll_votes(&"aa".repeat(32), &poll_id, None, 100)
            .unwrap()
            .votes
            .is_empty()
    );
    block("block-creator", 20, &["bob", "creator"]);
    assert!(
        store
            .poll_votes(&group, &poll_id, None, 100)
            .unwrap()
            .votes
            .is_empty()
    );
}

#[test]
fn poll_votes_and_tallies_agree_across_stitched_reinit_lineage() {
    let account = SqliteAccountStorage::in_memory().unwrap();
    let g1 = "11".repeat(16);
    let g2 = "22".repeat(16);
    let store = account.app_storage();
    store
        .ensure_account_projection_with_identity("local", "alice")
        .unwrap();
    account
        .lock()
        .unwrap()
        .execute_batch(&format!(
            "INSERT INTO app_group_reinit_continuity
             (predecessor_group_id_hex, successor_group_id_hex, old_group_epoch, new_ciphersuite, stitched_at)
             VALUES ('{g1}', '{g2}', 3, 32, 999);"
        ))
        .unwrap();

    let poll_g1 = "a1".repeat(32);
    let mut poll_1 = poll(&poll_g1, "creator", 100);
    poll_1.group_id_hex = g1.clone();
    store.record_app_event(&poll_1).unwrap();

    let mut alice_vote = poll_response(&"b1".repeat(32), "alice", &poll_g1, 110, "0", "sent");
    alice_vote.group_id_hex = g1.clone();
    store.record_app_event(&alice_vote).unwrap();

    let mut bob_vote_g1 = poll_response(&"b2".repeat(32), "bob", &poll_g1, 120, "0", "received");
    bob_vote_g1.group_id_hex = g1.clone();
    store.record_app_event(&bob_vote_g1).unwrap();

    let mut bob_vote_g2 = poll_response(&"b3".repeat(32), "bob", &poll_g1, 130, "1", "received");
    bob_vote_g2.group_id_hex = g2.clone();
    store.record_app_event(&bob_vote_g2).unwrap();

    let erin_vote_id = "b4".repeat(32);
    let mut erin_vote_g1 = poll_response(&erin_vote_id, "erin", &poll_g1, 115, "1", "received");
    erin_vote_g1.group_id_hex = g1.clone();
    store.record_app_event(&erin_vote_g1).unwrap();

    let mut erin_del_g2 = delete(&"b5".repeat(32), "erin", &erin_vote_id, 140);
    erin_del_g2.group_id_hex = g2.clone();
    store.record_app_event(&erin_del_g2).unwrap();

    let poll_g2 = "a2".repeat(32);
    let mut poll_2 = poll(&poll_g2, "creator", 200);
    poll_2.group_id_hex = g2.clone();
    store.record_app_event(&poll_2).unwrap();

    let mut alice_vote_2 = poll_response(&"c1".repeat(32), "alice", &poll_g2, 210, "1", "sent");
    alice_vote_2.group_id_hex = g2.clone();
    store.record_app_event(&alice_vote_2).unwrap();

    let assert_votes_match_tally = |query_group: &str, poll_id: &str, expected: &[PollVote]| {
        let votes = store
            .poll_votes(query_group, poll_id, None, 100)
            .unwrap()
            .votes;
        assert_eq!(votes.as_slice(), expected);
        let projected = store
            .timeline_message(query_group, poll_id)
            .unwrap()
            .unwrap()
            .poll
            .unwrap();
        assert_eq!(votes.len() as u64, projected.participants);
        for option in &projected.options {
            let voters = votes
                .iter()
                .filter(|vote| vote.option_ids.contains(&option.id))
                .count() as u64;
            assert_eq!(voters, option.votes, "option {}", option.id);
        }
    };

    let expected_poll_1 = [
        PollVote {
            voter: "alice".into(),
            option_ids: vec!["0".into()],
            voted_at: 110,
        },
        PollVote {
            voter: "bob".into(),
            option_ids: vec!["1".into()],
            voted_at: 130,
        },
    ];
    assert_votes_match_tally(&g2, &poll_g1, &expected_poll_1);
    assert_votes_match_tally(&g1, &poll_g1, &expected_poll_1);

    let expected_poll_2 = [PollVote {
        voter: "alice".into(),
        option_ids: vec!["1".into()],
        voted_at: 210,
    }];
    assert_votes_match_tally(&g2, &poll_g2, &expected_poll_2);
    assert_votes_match_tally(&g1, &poll_g2, &expected_poll_2);
}

#[test]
fn poll_votes_page_by_vote_time_then_voter_with_an_exclusive_cursor() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let group = "11".repeat(32);
    let poll_id = "22".repeat(32);
    store
        .record_app_event(&poll(&poll_id, "creator", 100))
        .unwrap();
    for (id, voter, at) in [
        ("31", "erin", 150),
        ("32", "carol", 120),
        ("33", "bob", 120),
        ("34", "dave", 130),
        ("35", "alice", 110),
    ] {
        store
            .record_app_event(&poll_response(
                &id.repeat(32),
                voter,
                &poll_id,
                at,
                "0",
                "received",
            ))
            .unwrap();
    }

    // A damaged newer response retains its edge but must fall back to the
    // previous valid vote before pagination, just as the tally does.
    let damaged_id = "36".repeat(32);
    store
        .record_app_event(&poll_response(
            &damaged_id,
            "bob",
            &poll_id,
            180,
            "1",
            "received",
        ))
        .unwrap();
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE app_events SET tags_json = '{' WHERE group_id_hex = ?1 AND message_id_hex = ?2",
            params![&group, &damaged_id],
        )
        .unwrap();

    let mut after = None;
    let mut pages = Vec::new();
    loop {
        let page = store.poll_votes(&group, &poll_id, after, 2).unwrap();
        pages.push(
            page.votes
                .iter()
                .map(|vote| vote.voter.as_str().to_owned())
                .collect::<Vec<_>>(),
        );
        after = page
            .votes
            .last()
            .map(|vote| (vote.voted_at, vote.voter.clone()));
        if !page.has_more_after {
            break;
        }
    }
    assert_eq!(
        pages,
        [vec!["alice", "bob"], vec!["carol", "dave"], vec!["erin"]]
    );
    for limit in [0, 101] {
        let refused = store.poll_votes(&group, &poll_id, None, limit);
        assert!(
            matches!(&refused, Err(StorageError::Serialization(message))
                if message == "poll votes limit must be 1..=100"),
            "{refused:?}"
        );
    }
}

#[test]
fn poll_votes_are_empty_for_non_poll_and_deleted_poll_rows() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let group = "11".repeat(32);
    let poll_id = "22".repeat(32);
    store
        .record_app_event(&chat("chat", "alice", 1, "hello"))
        .unwrap();
    store
        .record_app_event(&poll(&poll_id, "creator", 100))
        .unwrap();
    store
        .record_app_event(&poll_response(
            &"31".repeat(32),
            "bob",
            &poll_id,
            150,
            "0",
            "received",
        ))
        .unwrap();
    assert!(
        store
            .poll_votes(&group, "chat", None, 100)
            .unwrap()
            .votes
            .is_empty()
    );
    assert_eq!(
        store
            .poll_votes(&group, &poll_id, None, 100)
            .unwrap()
            .votes
            .len(),
        1
    );

    store
        .record_app_event(&delete(&"32".repeat(32), "creator", &poll_id, 160))
        .unwrap();
    assert!(
        store
            .poll_votes(&group, &poll_id, None, 100)
            .unwrap()
            .votes
            .is_empty()
    );
}

#[test]
fn poll_response_moderator_delete_falls_back_but_cross_author_delete_does_not() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let poll_id = "12".repeat(32);
    let older = "13".repeat(32);
    let newer = "14".repeat(32);
    store
        .record_app_event(&poll(&poll_id, "creator", 100))
        .unwrap();
    store
        .record_app_event(&poll_response(
            &older, "bob", &poll_id, 150, "0", "received",
        ))
        .unwrap();
    store
        .record_app_event(&poll_response(
            &newer, "bob", &poll_id, 160, "1", "received",
        ))
        .unwrap();

    store
        .record_app_event(&delete(&"15".repeat(32), "admin", &newer, 170))
        .unwrap();
    let projected = store
        .timeline_message(&"11".repeat(32), &poll_id)
        .unwrap()
        .unwrap()
        .poll
        .unwrap();
    assert_eq!(projected.options[1].votes, 1);

    store
        .record_app_event(&moderated_delete(&"16".repeat(32), "admin", &newer, 180))
        .unwrap();
    let projected = store
        .timeline_message(&"11".repeat(32), &poll_id)
        .unwrap()
        .unwrap()
        .poll
        .unwrap();
    assert_eq!(projected.participants, 1);
    assert_eq!(projected.options[0].votes, 1);
    assert_eq!(projected.options[1].votes, 0);
}

#[test]
fn poll_projection_is_independent_of_response_arrival_order() {
    let poll_id = "12".repeat(32);
    let older = poll_response(&"13".repeat(32), "bob", &poll_id, 140, "0", "received");
    let newer = poll_response(&"14".repeat(32), "bob", &poll_id, 150, "1", "received");
    let mut projections = Vec::new();
    for responses in [[&older, &newer], [&newer, &older]] {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        store
            .record_app_event(&poll(&poll_id, "creator", 100))
            .unwrap();
        for response in responses {
            store.record_app_event(response).unwrap();
        }
        projections.push(
            store
                .timeline_message(&"11".repeat(32), &poll_id)
                .unwrap()
                .unwrap()
                .poll
                .unwrap(),
        );
    }
    assert_eq!(projections[0], projections[1]);
    assert_eq!(
        projections[0]
            .options
            .iter()
            .map(|option| option.votes)
            .collect::<Vec<_>>(),
        [0, 1]
    );
}

#[test]
fn poll_delete_fallback_ignores_deleted_rows_before_the_retention_bound() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let poll_id = "22".repeat(32);
    store
        .record_app_event(&poll(&poll_id, "creator", 100))
        .unwrap();
    let response_ids = (0_u64..65)
        .map(|index| format!("{:064x}", index + 1))
        .collect::<Vec<_>>();
    for (index, response_id) in response_ids.iter().enumerate() {
        store
            .record_app_event(&poll_response(
                response_id,
                "bob",
                &poll_id,
                150,
                if index == 0 { "0" } else { "1" },
                "received",
            ))
            .unwrap();
    }
    for (index, response_id) in response_ids.iter().enumerate().skip(1) {
        store
            .record_app_event(&delete(
                &format!("{:064x}", index + 1_000),
                "bob",
                response_id,
                170,
            ))
            .unwrap();
    }

    let projected = store
        .timeline_message(&"11".repeat(32), &poll_id)
        .unwrap()
        .unwrap()
        .poll
        .unwrap();
    assert_eq!(projected.participants, 1);
    assert_eq!(
        projected
            .options
            .iter()
            .map(|option| option.votes)
            .collect::<Vec<_>>(),
        [1, 0]
    );
}

#[test]
fn multiple_choice_poll_counts_one_participant_across_selected_options() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let poll_id = "77".repeat(32);
    let mut multiple = poll(&poll_id, "creator", 100);
    multiple.tags = cgka_traits::poll_tags(
        100,
        "Drink?",
        &["Tea".to_owned(), "Coffee".to_owned()],
        cgka_traits::PollType::MultipleChoice,
        Some(200),
    )
    .unwrap();
    store.record_app_event(&multiple).unwrap();
    store
        .record_app_event(&poll_response_options(
            &"88".repeat(32),
            "bob",
            &poll_id,
            150,
            &["0", "1"],
            "received",
        ))
        .unwrap();

    let projected = store
        .timeline_message(&"11".repeat(32), &poll_id)
        .unwrap()
        .unwrap()
        .poll
        .unwrap();
    assert_eq!(projected.participants, 1);
    assert_eq!(
        projected
            .options
            .iter()
            .map(|option| option.votes)
            .collect::<Vec<_>>(),
        [1, 1]
    );
}

#[test]
fn sibling_device_vote_is_local_without_overloading_delivery_direction() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .ensure_account_projection_with_identity("local", "alice")
        .unwrap();
    let poll_id = "99".repeat(32);
    store
        .record_app_event(&poll(&poll_id, "creator", 100))
        .unwrap();
    store
        .record_app_event(&poll_response(
            &"aa".repeat(32),
            "alice",
            &poll_id,
            150,
            "1",
            "received",
        ))
        .unwrap();

    let projected = store
        .timeline_message(&"11".repeat(32), &poll_id)
        .unwrap()
        .unwrap()
        .poll
        .unwrap();
    assert_eq!(projected.local_selection, ["1"]);
}

fn reply(id: &str, sender: &str, target: &str, at: u64, plaintext: &str) -> StoredAppEvent {
    StoredAppEvent {
        group_id_hex: "11".repeat(32),
        message_id_hex: id.to_owned(),
        source_message_id_hex: Some(format!("source-{id}")),
        source_epoch: None,
        direction: "received".to_owned(),
        sender: sender.to_owned(),
        plaintext: plaintext.to_owned(),
        kind: MARMOT_APP_EVENT_KIND_CHAT,
        tags: vec![
            vec![EVENT_REF_TAG.to_owned(), target.to_owned()],
            vec![QUOTE_REF_TAG.to_owned(), target.to_owned()],
        ],
        recorded_at: at,
        received_at: at,
        origin_commit_id: None,
        moderation_grant: false,
    }
}

fn delete(id: &str, sender: &str, target: &str, at: u64) -> StoredAppEvent {
    StoredAppEvent {
        group_id_hex: "11".repeat(32),
        message_id_hex: id.to_owned(),
        source_message_id_hex: Some(format!("source-{id}")),
        source_epoch: None,
        direction: "received".to_owned(),
        sender: sender.to_owned(),
        plaintext: String::new(),
        kind: MARMOT_APP_EVENT_KIND_DELETE,
        tags: vec![vec![EVENT_REF_TAG.to_owned(), target.to_owned()]],
        recorded_at: at,
        received_at: at,
        origin_commit_id: None,
        moderation_grant: false,
    }
}

fn moderated_delete(id: &str, sender: &str, target: &str, at: u64) -> StoredAppEvent {
    let mut event = delete(id, sender, target, at);
    event.moderation_grant = true;
    event
}

#[test]
fn oversized_timeline_id_sets_are_chunked() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let ids = (0..=SQLITE_BIND_PARAMETER_CHUNK)
        .map(|index| format!("message-{index:04}"))
        .collect::<Vec<_>>();
    app.record_app_event(&chat(&ids[0], "alice", 20, "first chunk"))
        .unwrap();
    app.record_app_event(&chat(
        &ids[SQLITE_BIND_PARAMETER_CHUNK],
        "alice",
        10,
        "second chunk",
    ))
    .unwrap();
    app.record_app_event(&reply(
        "reply",
        "bob",
        &ids[SQLITE_BIND_PARAMETER_CHUNK],
        30,
        "answer",
    ))
    .unwrap();

    let conn = store.lock().unwrap();
    assert_eq!(
        reply_message_ids_for_targets_tx(&conn, &"11".repeat(32), &ids).unwrap(),
        BTreeSet::from(["reply".to_owned()])
    );
    let records =
        timeline_records_by_ids_tx(&conn, &"11".repeat(32), ids.iter().cloned().collect()).unwrap();
    assert_eq!(
        records
            .iter()
            .map(|record| record.message_id_hex.as_str())
            .collect::<Vec<_>>(),
        vec![ids[SQLITE_BIND_PARAMETER_CHUNK].as_str(), ids[0].as_str()]
    );
    let previews = load_reply_previews(
        &conn,
        ids.iter().map(|id| ("11".repeat(32), id.clone())).collect(),
        &mut HashMap::new(),
    )
    .unwrap();
    assert_eq!(
        previews[&"11".repeat(32)]
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([ids[0].as_str(), ids[SQLITE_BIND_PARAMETER_CHUNK].as_str()])
    );
}

#[test]
fn timeline_rebuild_tolerates_one_corrupt_source_tag_blob() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let group_id = "11".repeat(32);
    app.record_app_event(&chat("corrupt", "alice", 10, "first"))
        .unwrap();
    app.record_app_event(&chat("healthy", "bob", 20, "second"))
        .unwrap();
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE app_events SET tags_json = 'not-json'
             WHERE group_id_hex = ?1 AND message_id_hex = 'corrupt'",
            params![&group_id],
        )
        .unwrap();

    app.rebuild_message_timeline_for_group(&group_id)
        .expect("a malformed tag blob must not poison the group rebuild");
    let page = app
        .message_timeline(TimelineMessageQuery {
            group_id_hex: Some(group_id),
            ..TimelineMessageQuery::default()
        })
        .unwrap();
    assert_eq!(page.messages.len(), 2);
    assert!(
        page.messages
            .iter()
            .find(|message| message.message_id_hex == "corrupt")
            .unwrap()
            .tags
            .is_empty()
    );
}

fn edit(id: &str, sender: &str, target: &str, at: u64, plaintext: &str) -> StoredAppEvent {
    StoredAppEvent {
        group_id_hex: "11".repeat(32),
        message_id_hex: id.to_owned(),
        source_message_id_hex: Some(format!("source-{id}")),
        source_epoch: None,
        direction: "received".to_owned(),
        sender: sender.to_owned(),
        plaintext: plaintext.to_owned(),
        kind: MARMOT_APP_EVENT_KIND_EDIT,
        tags: vec![vec![EVENT_REF_TAG.to_owned(), target.to_owned()]],
        recorded_at: at,
        received_at: at,
        origin_commit_id: None,
        moderation_grant: false,
    }
}

fn fail_on_timeline_delete(store: &SqliteAccountStorage) {
    // This deliberately trips on any materialized-row delete. Use it only in
    // tests that should upsert existing timeline rows, not remove targeted rows.
    let conn = store.lock().unwrap();
    conn.execute_batch(
        "CREATE TRIGGER panic_message_timeline_delete
         BEFORE DELETE ON message_timeline
         BEGIN
            SELECT RAISE(FAIL, 'unexpected full timeline delete');
         END;",
    )
    .unwrap();
}

fn group_system(id: &str, system_type: &str, at: u64) -> StoredAppEvent {
    StoredAppEvent {
        group_id_hex: "11".repeat(32),
        message_id_hex: id.to_owned(),
        // Synthesized group system rows carry a null source so several rows
        // from one commit don't collide on the partial unique source index.
        source_message_id_hex: None,
        source_epoch: None,
        direction: "system".to_owned(),
        sender: "alice".to_owned(),
        plaintext: format!(r#"{{"v":1,"system_type":"{system_type}","text":"","data":{{}}}}"#),
        kind: MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
        tags: vec![vec!["system".to_owned(), system_type.to_owned()]],
        recorded_at: at,
        received_at: at,
        origin_commit_id: None,
        moderation_grant: false,
    }
}

fn list_for_group(store: &SqliteAppStorage, group_id_hex: &str) -> Vec<TimelineMessageRecord> {
    store
        .message_timeline(TimelineMessageQuery {
            group_id_hex: Some(group_id_hex.to_owned()),
            ..TimelineMessageQuery::default()
        })
        .unwrap()
        .messages
}

fn list(store: &SqliteAppStorage) -> Vec<TimelineMessageRecord> {
    store
        .message_timeline(TimelineMessageQuery {
            group_id_hex: Some("11".repeat(32)),
            ..TimelineMessageQuery::default()
        })
        .unwrap()
        .messages
}

#[test]
fn timeline_reads_preserve_every_pinned_retention_state() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let group_id = "11".repeat(32);

    let mut finite = chat("finite", "alice", 10, "expires");
    finite.source_epoch = Some(4);
    let finite_update = app
        .record_app_event_with_retention(
            &finite,
            Some(AppMessageRetentionDecision::new(finite.recorded_at, 300)),
        )
        .unwrap();
    assert_eq!(finite_update.messages[0].source_epoch, Some(4));
    assert_eq!(finite_update.messages[0].retention_seconds, Some(300));
    assert_eq!(finite_update.messages[0].retention_expires_at, Some(310));

    let disabled = chat("disabled", "alice", 20, "kept");
    app.record_app_event_with_retention(
        &disabled,
        Some(AppMessageRetentionDecision::new(disabled.recorded_at, 0)),
    )
    .unwrap();
    app.record_app_event(&chat("legacy", "alice", 30, "safe retain"))
        .unwrap();
    let overflow = chat("overflow", "alice", 40, "no finite expiry");
    app.record_app_event_with_retention(
        &overflow,
        Some(AppMessageRetentionDecision::new(u64::MAX, 1)),
    )
    .unwrap();

    let queried = app
        .message_timeline(TimelineMessageQuery {
            group_id_hex: Some(group_id.clone()),
            pagination: TimelinePagination {
                limit: Some(10),
                ..TimelinePagination::default()
            },
            ..TimelineMessageQuery::default()
        })
        .unwrap()
        .messages;
    let ids = queried
        .iter()
        .map(|record| record.message_id_hex.clone())
        .collect::<BTreeSet<_>>();
    let by_id = timeline_records_by_ids_tx(&store.lock().unwrap(), &group_id, ids).unwrap();

    let retention_by_id = |records: &[TimelineMessageRecord]| {
        records
            .iter()
            .map(|record| {
                (
                    record.message_id_hex.clone(),
                    (record.retention_seconds, record.retention_expires_at),
                )
            })
            .collect::<BTreeMap<_, _>>()
    };
    let expected = BTreeMap::from([
        ("disabled".to_owned(), (Some(0), None)),
        ("finite".to_owned(), (Some(300), Some(310))),
        ("legacy".to_owned(), (None, None)),
        ("overflow".to_owned(), (Some(1), None)),
    ]);
    assert_eq!(retention_by_id(&queried), expected);
    assert_eq!(retention_by_id(&by_id), expected);

    app.rebuild_message_timeline_for_group(&group_id).unwrap();
    assert_eq!(retention_by_id(&list(&app)), expected);
}

#[test]
fn incremental_retention_finalization_is_visible_without_stale_projection_data() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let group_id = "11".repeat(32);
    let optimistic = chat("optimistic", "alice", 50, "pending");

    let initial = store.record_app_event(&optimistic).unwrap();
    assert_eq!(initial.messages[0].source_epoch, None);
    assert_eq!(initial.messages[0].retention_seconds, None);
    assert_eq!(initial.messages[0].retention_expires_at, None);

    let finalized = store
        .finalize_app_event_source_retention(
            &group_id,
            "optimistic",
            Some("source-optimistic"),
            9,
            AppMessageRetentionDecision::new(50, 300),
        )
        .unwrap()
        .expect("retention finalization update");
    assert_eq!(finalized.messages[0].source_epoch, Some(9));
    assert_eq!(finalized.messages[0].retention_seconds, Some(300));
    assert_eq!(finalized.messages[0].retention_expires_at, Some(350));

    let mut reprojected = optimistic;
    reprojected.plaintext = "updated projection".to_owned();
    reprojected.source_message_id_hex = Some("later-duplicate-source".to_owned());
    let update = store.record_app_event(&reprojected).unwrap();
    assert_eq!(update.messages[0].source_epoch, Some(9));
    assert_eq!(update.messages[0].retention_seconds, Some(300));
    assert_eq!(update.messages[0].retention_expires_at, Some(350));

    let page = list(&store);
    assert_eq!(page[0].source_epoch, Some(9));
    assert_eq!(
        page[0].source_message_id_hex.as_deref(),
        Some("source-optimistic"),
        "reprojection must retain the first durable transport source id",
    );
    assert_eq!(page[0].retention_seconds, Some(300));
    assert_eq!(page[0].retention_expires_at, Some(350));
}

fn group_system_from_commit(
    id: &str,
    system_type: &str,
    at: u64,
    origin_commit_id: &str,
) -> StoredAppEvent {
    let mut event = group_system(id, system_type, at);
    event.origin_commit_id = Some(origin_commit_id.to_owned());
    event
}

#[test]
fn invalidate_by_origin_commit_tombstones_all_rows_from_one_commit() {
    // A single rolled-back commit can have synthesized several kind-1210
    // system rows (e.g. it added two members). Invalidating by origin commit
    // must tombstone every one of them while leaving rows from other commits
    // (and from the winning branch) untouched.
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&group_system_from_commit(
            "losing-added",
            "member_added",
            10,
            "commit-losing",
        ))
        .unwrap();
    store
        .record_app_event(&group_system_from_commit(
            "losing-admin",
            "admin_added",
            11,
            "commit-losing",
        ))
        .unwrap();
    store
        .record_app_event(&group_system_from_commit(
            "winning-added",
            "member_added",
            12,
            "commit-winning",
        ))
        .unwrap();

    let update = store
        .invalidate_app_events_by_origin_commit("commit-losing", "LosingBranch")
        .unwrap()
        .expect("matched rows should produce an update");
    // Both losing-branch rows are reported as changed; the winning row is not.
    let changed_ids: Vec<&str> = update
        .changes
        .iter()
        .map(|change| match change {
            TimelineMessageChange::Upsert { message, .. } => message.message_id_hex.as_str(),
            TimelineMessageChange::Remove { message_id_hex, .. } => message_id_hex.as_str(),
        })
        .collect();
    assert!(changed_ids.contains(&"losing-added"));
    assert!(changed_ids.contains(&"losing-admin"));
    assert!(!changed_ids.contains(&"winning-added"));
    assert_eq!(changed_ids.len(), 2, "one change per withdrawn row");

    // Rows are kept (tombstoned), not deleted; both losing rows carry the
    // invalidation status while the winning row stays live.
    let rows = list(&store);
    let status = |id: &str| {
        rows.iter()
            .find(|row| row.message_id_hex == id)
            .map(|row| row.invalidation_status.clone())
    };
    assert_eq!(
        status("losing-added"),
        Some(Some("LosingBranch".to_owned()))
    );
    assert_eq!(
        status("losing-admin"),
        Some(Some("LosingBranch".to_owned()))
    );
    assert_eq!(status("winning-added"), Some(None));
}

#[test]
fn invalidate_by_origin_commit_is_a_noop_for_already_invalidated_rows() {
    // The engine can name the same superseded commit more than once (e.g. a
    // replayed withdrawal event). The second invalidation must be a no-op: it
    // returns no projection update and does not overwrite the recorded reason.
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&group_system_from_commit(
            "losing-added",
            "member_added",
            10,
            "commit-losing",
        ))
        .unwrap();

    assert!(
        store
            .invalidate_app_events_by_origin_commit("commit-unknown", "LosingBranch")
            .unwrap()
            .is_none(),
        "a commit that owns no row matches nothing"
    );
    assert!(
        store
            .invalidate_app_events_by_origin_commit("commit-losing", "SupersededByBranchSelection",)
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .invalidate_app_events_by_origin_commit("commit-losing", "LosingBranch")
            .unwrap()
            .is_none(),
        "re-invalidating the same commit must be a no-op"
    );
    let rows = list(&store);
    let status = rows
        .iter()
        .find(|row| row.message_id_hex == "losing-added")
        .map(|row| row.invalidation_status.clone());
    assert_eq!(
        status,
        Some(Some("SupersededByBranchSelection".to_owned())),
        "the first recorded reason must survive a duplicate withdrawal"
    );
}

#[test]
fn reupsert_with_none_origin_preserves_existing_commit_link() {
    // A deterministic kind-1210 row can be written first from direct ingest
    // with Some(origin_commit_id) and later re-derived through an
    // unattributed convergence path that passes None. The re-upsert must not
    // clear the stored commit link, otherwise a later fork recovery can no
    // longer find/tombstone the row by origin commit.
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&group_system_from_commit(
            "row",
            "member_added",
            10,
            "commit-losing",
        ))
        .unwrap();
    // Re-upsert the same (group_id, message_id) with no attribution.
    store
        .record_app_event(&group_system("row", "member_added", 10))
        .unwrap();

    // The row must still be discoverable and tombstoned by its origin commit.
    let update = store
        .invalidate_app_events_by_origin_commit("commit-losing", "LosingBranch")
        .unwrap()
        .expect("origin commit link must survive the None re-upsert");
    let changed_ids: Vec<&str> = update
        .changes
        .iter()
        .map(|change| match change {
            TimelineMessageChange::Upsert { message, .. } => message.message_id_hex.as_str(),
            TimelineMessageChange::Remove { message_id_hex, .. } => message_id_hex.as_str(),
        })
        .collect();
    assert!(changed_ids.contains(&"row"));
    let rows = list(&store);
    let status = rows
        .iter()
        .find(|row| row.message_id_hex == "row")
        .map(|row| row.invalidation_status.clone());
    assert_eq!(status, Some(Some("LosingBranch".to_owned())));
}

#[test]
fn rerecording_an_origin_commit_invalidated_row_keeps_its_tombstone() {
    // #1608. Every invalidator's tombstone is terminal for a re-record of the
    // same id: fork recovery re-synthesizes a deterministic kind-1210 row on
    // session replay or rejoin reprocessing; a relay redelivers a message the
    // engine withdrew (`AppMessageInvalidated` is terminal by construction);
    // and a terminal group's swept send can never legitimately publish. A
    // revived row, or an erased reason, renders different histories for two
    // members that agree on the CGKA state. Each reason stays its own row: a
    // reason-specific revival carve-out is caught only by its own row.
    type Invalidate = fn(&SqliteAppStorage) -> StorageResult<Option<TimelineProjectionUpdate>>;
    let cases: [(StoredAppEvent, &str, Invalidate); 4] = [
        (
            group_system_from_commit("losing-added", "member_added", 10, "commit-losing"),
            "SupersededByBranchSelection",
            |store| {
                store.invalidate_app_events_by_origin_commit(
                    "commit-losing",
                    "SupersededByBranchSelection",
                )
            },
        ),
        (
            chat("target", "alice", 1, "hello"),
            "LosingBranch",
            |store| store.invalidate_app_event_by_source("source-target", "LosingBranch"),
        ),
        (
            chat("target", "alice", 1, "hello"),
            "UndecryptableInCanonicalState",
            |store| {
                store.invalidate_app_event_by_message_id(
                    &"11".repeat(32),
                    "target",
                    "UndecryptableInCanonicalState",
                )
            },
        ),
        (
            pending_sent(&"11".repeat(32), "held", 10),
            "local_publish_failed",
            |store| {
                store.invalidate_pending_sent_app_events_for_group(
                    &"11".repeat(32),
                    "local_publish_failed",
                )
            },
        ),
    ];
    for (event, reason, invalidate) in cases {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        store.record_app_event(&event).unwrap();
        invalidate(&store)
            .unwrap()
            .expect("matched rows should produce an update");

        let update = store.record_app_event(&event).unwrap();

        assert_eq!(
            update
                .messages
                .iter()
                .find(|message| message.message_id_hex == event.message_id_hex)
                .map(|message| message.invalidation_status.clone()),
            Some(Some(reason.to_owned())),
            "{reason}: the re-record must project the row as the tombstone it already is"
        );
        let rows = list(&store);
        assert_eq!(rows.len(), 1, "{reason}");
        assert_eq!(rows[0].invalidation_status.as_deref(), Some(reason));
    }
}

#[test]
fn batch_withdrawal_triggers() {
    for path in ["origin", "revival", "terminal"] {
        for targets in [["a", "b"], ["b", "a"]] {
            let app = SqliteAccountStorage::in_memory().unwrap().app_storage();
            for (id, at) in [("a", 10), ("b", 11)] {
                app.record_app_event(&chat(id, "alice", at, id)).unwrap();
                app.record_app_event(&reply(&format!("reply-{id}"), "bob", id, at + 10, "quote"))
                    .unwrap();
            }
            for (id, target, at) in [("first", targets[0], 12), ("second", targets[1], 13)] {
                let mut event = delete(id, "alice", target, at);
                event.origin_commit_id = Some("commit".to_owned());
                if path == "terminal" {
                    event.direction = "sent".to_owned();
                    event.source_message_id_hex = None;
                }
                app.record_app_event(&event).unwrap();
            }
            if path == "revival" {
                app.invalidate_app_events_by_origin_commit(
                    "commit",
                    BRANCH_SELECTION_WITHDRAWAL_REASON,
                )
                .unwrap();
            }
            let update = match path {
                "origin" => app.invalidate_app_events_by_origin_commit("commit", "LosingBranch"),
                "revival" => app.clear_branch_selection_withdrawal_by_origin_commit("commit"),
                "terminal" => app.invalidate_pending_sent_app_events_for_group(
                    &"11".repeat(32),
                    LOCAL_PUBLISH_FAILED_REASON,
                ),
                _ => unreachable!(),
            }
            .unwrap()
            .unwrap();
            let mut changes = update
                .changes
                .iter()
                .map(|change| match change {
                    TimelineMessageChange::Upsert { message, trigger } => (
                        message.message_id_hex.as_str(),
                        message.deleted,
                        trigger.clone(),
                    ),
                    TimelineMessageChange::Remove { .. } => panic!("{path}: unexpected removal"),
                })
                .collect::<Vec<_>>();
            changes.sort_by_key(|(id, ..)| *id);
            assert_eq!(
                changes,
                [
                    (
                        "a",
                        path == "revival",
                        TimelineUpdateTrigger::MessageEditedOrReprojected
                    ),
                    (
                        "b",
                        path == "revival",
                        TimelineUpdateTrigger::MessageEditedOrReprojected
                    ),
                    ("reply-a", false, TimelineUpdateTrigger::ReplyPreviewChanged),
                    ("reply-b", false, TimelineUpdateTrigger::ReplyPreviewChanged),
                ],
                "{path}, {targets:?}"
            );
        }
    }
}

#[test]
fn batch_overlap_triggers() {
    for path in ["origin", "revival", "terminal"] {
        for ids in [["a-event", "z-event"], ["z-event", "a-event"]] {
            for (first, second, target, damaged) in [
                (
                    edit(ids[0], "alice", "parent", 12, "edited"),
                    reply(ids[1], "alice", "parent", 13, "quote"),
                    ids[1],
                    None,
                ),
                (
                    delete(ids[0], "alice", "reaction", 12),
                    delete(ids[1], "alice", "parent", 13),
                    "parent",
                    None,
                ),
                (
                    reaction(ids[0], "alice", "parent", 12, "-"),
                    delete(ids[1], "alice", "parent", 13),
                    "parent",
                    None,
                ),
                (
                    edit(ids[0], "alice", "parent", 12, "edited"),
                    reaction(ids[1], "alice", "parent", 13, "-"),
                    "parent",
                    Some(ids[0]),
                ),
                (
                    reaction(ids[0], "alice", "quoted", 12, "-"),
                    delete(ids[1], "alice", "parent", 13),
                    "quoted",
                    None,
                ),
                (
                    delete(ids[0], "alice", "live-edit", 12),
                    reaction(ids[1], "alice", "parent", 13, "-"),
                    "parent",
                    None,
                ),
                (
                    edit(ids[0], "alice", "parent", 12, "edited"),
                    reaction(ids[1], "alice", "quoted", 13, "-"),
                    "quoted",
                    None,
                ),
            ] {
                let app = SqliteAccountStorage::in_memory().unwrap().app_storage();
                app.record_app_event(&chat("parent", "alice", 10, "original"))
                    .unwrap();
                app.record_app_event(&reaction("reaction", "alice", "parent", 11, "+"))
                    .unwrap();
                app.record_app_event(&edit("live-edit", "alice", "parent", 11, "live edit"))
                    .unwrap();
                app.record_app_event(&reply("quoted", "alice", "parent", 11, "quote"))
                    .unwrap();
                let events = if ids[0] < ids[1] {
                    [first, second]
                } else {
                    [second, first]
                };
                for mut event in events {
                    event.origin_commit_id = Some("commit".to_owned());
                    if path == "terminal" {
                        event.direction = "sent".to_owned();
                        event.source_message_id_hex = None;
                    }
                    app.record_app_event(&event).unwrap();
                }
                if path == "revival" {
                    app.invalidate_app_events_by_origin_commit(
                        "commit",
                        BRANCH_SELECTION_WITHDRAWAL_REASON,
                    )
                    .unwrap();
                }
                if let Some(id) = damaged {
                    app.lock().unwrap().execute(
                        "UPDATE app_events SET tags_json = 'not-json' WHERE message_id_hex = ?1",
                        params![id],
                    ).unwrap();
                }
                let update = match path {
                    "origin" => {
                        app.invalidate_app_events_by_origin_commit("commit", "LosingBranch")
                    }
                    "revival" => app.clear_branch_selection_withdrawal_by_origin_commit("commit"),
                    "terminal" => app.invalidate_pending_sent_app_events_for_group(
                        &"11".repeat(32),
                        LOCAL_PUBLISH_FAILED_REASON,
                    ),
                    _ => unreachable!(),
                }
                .unwrap()
                .unwrap();
                let triggers = update
                    .changes
                    .iter()
                    .filter_map(|change| match change {
                        TimelineMessageChange::Upsert { message, trigger }
                            if message.message_id_hex == target =>
                        {
                            Some(trigger.clone())
                        }
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    triggers,
                    [TimelineUpdateTrigger::MessageEditedOrReprojected],
                    "{path}, {ids:?}, {target}"
                );
            }
        }
    }
}

#[test]
fn modifier_withdrawal_triggers() {
    for modifier in ["edit", "edit-and-reaction", "reaction", "poll-response"] {
        let app = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let parent_id = "22".repeat(32);
        let parent = if modifier == "poll-response" {
            poll(&parent_id, "alice", 10)
        } else {
            chat(&parent_id, "alice", 10, "original")
        };
        app.record_app_event(&parent).unwrap();
        app.record_app_event(&reaction("reaction", "alice", &parent_id, 11, "+"))
            .unwrap();
        app.record_app_event(&reply("quoted", "bob", &parent_id, 12, "quote"))
            .unwrap();
        let target = match modifier {
            "edit" | "edit-and-reaction" => {
                app.record_app_event(&edit("live-edit", "alice", &parent_id, 13, "live edit"))
                    .unwrap();
                "live-edit"
            }
            "reaction" => "reaction",
            "poll-response" => {
                app.record_app_event(&poll_response(
                    "vote", "alice", &parent_id, 13, "0", "received",
                ))
                .unwrap();
                "vote"
            }
            _ => unreachable!(),
        };
        let mut targets = vec![target];
        if modifier == "edit-and-reaction" {
            targets.push("reaction");
        }
        for target in targets {
            let mut event = delete(&format!("delete-{target}"), "alice", target, 14);
            event.origin_commit_id = Some("commit".to_owned());
            app.record_app_event(&event).unwrap();
        }
        let update = app
            .invalidate_app_events_by_origin_commit("commit", "LosingBranch")
            .unwrap()
            .unwrap();
        let mut triggers = update
            .changes
            .iter()
            .map(|change| match change {
                TimelineMessageChange::Upsert { message, trigger } => {
                    if modifier.starts_with("edit") && message.message_id_hex == parent_id {
                        assert_eq!(message.plaintext, "live edit");
                    }
                    if modifier.starts_with("edit") && message.message_id_hex == "quoted" {
                        assert_eq!(
                            message.reply_preview.as_ref().unwrap().plaintext,
                            "live edit"
                        );
                    }
                    (message.message_id_hex.as_str(), trigger.clone())
                }
                TimelineMessageChange::Remove { .. } => panic!("unexpected removal"),
            })
            .collect::<Vec<_>>();
        triggers.sort_by_key(|(id, _)| *id);
        let mut expected = vec![(
            parent_id.as_str(),
            if modifier == "reaction" {
                TimelineUpdateTrigger::ReactionAdded
            } else {
                TimelineUpdateTrigger::MessageEditedOrReprojected
            },
        )];
        if modifier.starts_with("edit") {
            expected.push(("quoted", TimelineUpdateTrigger::ReplyPreviewChanged));
        }
        assert_eq!(triggers, expected, "{modifier}");
    }
}

#[test]
fn batch_confirmation_triggers() {
    for ids in [["a-delete", "z-delete"], ["z-delete", "a-delete"]] {
        let app = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let group = "11".repeat(32);
        app.record_app_event(&own_send("mine", 1)).unwrap();
        app.invalidate_app_event_by_message_id(&group, "mine", LOCAL_PUBLISH_FAILED_REASON)
            .unwrap();
        app.record_app_event(&reaction("seen", "peer", "mine", 2, "+"))
            .unwrap();
        app.record_app_event(&reply("answer", "peer", "mine", 3, "ok"))
            .unwrap();
        let mut deletes = [(ids[0], "seen", 4), (ids[1], "answer", 5)];
        if ids[0] > ids[1] {
            deletes.reverse();
        }
        for (id, target, at) in deletes {
            let mut event = delete(id, "peer", target, at);
            event.direction = "sent".to_owned();
            event.source_message_id_hex = None;
            app.record_app_event(&event).unwrap();
        }
        assert!(
            !app.timeline_message(&group, "mine")
                .unwrap()
                .unwrap()
                .recipient_confirmed
        );
        assert!(
            app.timeline_message(&group, "answer")
                .unwrap()
                .unwrap()
                .deleted
        );
        let update = app
            .invalidate_pending_sent_app_events_for_group(&group, LOCAL_PUBLISH_FAILED_REASON)
            .unwrap()
            .unwrap();
        assert_eq!(
            trigger_for(&update, "mine"),
            Some(TimelineUpdateTrigger::DeliveryOrSendStateChanged)
        );
        assert_eq!(
            trigger_for(&update, "answer"),
            Some(TimelineUpdateTrigger::MessageEditedOrReprojected)
        );
        assert!(
            app.timeline_message(&group, "mine")
                .unwrap()
                .unwrap()
                .recipient_confirmed
        );
        assert!(
            !app.timeline_message(&group, "answer")
                .unwrap()
                .unwrap()
                .deleted
        );
    }
}

#[test]
fn revalidating_an_origin_commit_revives_only_branch_selection_withdrawals() {
    // A convergence pass parks a losing commit and the app tombstones every
    // kind-1210 row it synthesized. A later pass holding deeper evidence
    // re-adopts that commit, so those rows describe canonical history again and
    // the revalidation must bring all of them back — while leaving rows another
    // commit owns, and rows withdrawn for a reason convergence cannot reverse,
    // exactly where they are.
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    for (id, system_type, at, commit) in [
        ("parked-added", "member_added", 10, "commit-parked"),
        ("parked-admin", "admin_added", 11, "commit-parked"),
        ("other-added", "member_added", 12, "commit-other"),
    ] {
        store
            .record_app_event(&group_system_from_commit(id, system_type, at, commit))
            .unwrap();
    }
    store
        .invalidate_app_events_by_origin_commit("commit-parked", BRANCH_SELECTION_WITHDRAWAL_REASON)
        .unwrap()
        .expect("the park must tombstone both rows");
    store
        .invalidate_app_events_by_origin_commit("commit-other", "LosingBranch")
        .unwrap()
        .expect("the other commit's row is withdrawn terminally");

    // A SECOND branch-selection tombstone, under a DIFFERENT origin commit.
    // Only the reason predicate separates this row from the parked commit's
    // rows, so without the `origin_commit_id` conjunct the revalidation below
    // would revive it too — which is the whole account's withdrawal history
    // being cleared by one unrelated re-adoption.
    store
        .record_app_event(&group_system_from_commit(
            "sibling-added",
            "member_added",
            13,
            "commit-sibling",
        ))
        .unwrap();
    store
        .invalidate_app_events_by_origin_commit(
            "commit-sibling",
            BRANCH_SELECTION_WITHDRAWAL_REASON,
        )
        .unwrap()
        .expect("a second commit is parked under the same reason");

    let update = store
        .clear_branch_selection_withdrawal_by_origin_commit("commit-parked")
        .unwrap()
        .expect("re-adoption must project an update");

    let changed_ids: Vec<&str> = update
        .changes
        .iter()
        .map(|change| match change {
            TimelineMessageChange::Upsert { message, .. } => message.message_id_hex.as_str(),
            TimelineMessageChange::Remove { message_id_hex, .. } => message_id_hex.as_str(),
        })
        .collect();
    assert!(changed_ids.contains(&"parked-added"));
    assert!(changed_ids.contains(&"parked-admin"));
    assert!(!changed_ids.contains(&"other-added"));
    assert!(!changed_ids.contains(&"sibling-added"));
    assert_eq!(changed_ids.len(), 2, "one change per revived row");

    let rows = list(&store);
    let status = |id: &str| {
        rows.iter()
            .find(|row| row.message_id_hex == id)
            .map(|row| row.invalidation_status.clone())
    };
    assert_eq!(status("parked-added"), Some(None));
    assert_eq!(status("parked-admin"), Some(None));
    assert_eq!(
        status("other-added"),
        Some(Some("LosingBranch".to_owned())),
        "a withdrawal convergence cannot reverse must stay terminal"
    );
    assert_eq!(
        status("sibling-added"),
        Some(Some(BRANCH_SELECTION_WITHDRAWAL_REASON.to_owned())),
        "another commit's branch-selection withdrawal is not this commit's to take back"
    );
}

#[test]
fn revalidating_leaves_other_withdrawal_reasons_and_live_rows_alone() {
    // The predicate is reason-scoped AND state-scoped: a row withdrawn under a
    // reason this primitive does not own is untouched even when the named
    // commit matches, and a live row is never rewritten. Both cases return
    // `None` so the caller can tell a real revival from a no-op.
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&group_system_from_commit(
            "terminal",
            "member_added",
            10,
            "commit-terminal",
        ))
        .unwrap();
    store
        .record_app_event(&group_system_from_commit(
            "live",
            "member_added",
            11,
            "commit-live",
        ))
        .unwrap();
    store
        .invalidate_app_events_by_origin_commit("commit-terminal", "LosingBranch")
        .unwrap()
        .expect("withdrawal");

    assert!(
        store
            .clear_branch_selection_withdrawal_by_origin_commit("commit-terminal")
            .unwrap()
            .is_none(),
        "only a branch-selection withdrawal may be taken back"
    );
    assert!(
        store
            .clear_branch_selection_withdrawal_by_origin_commit("commit-live")
            .unwrap()
            .is_none(),
        "a live row is left untouched rather than rewritten"
    );
    assert!(
        store
            .clear_branch_selection_withdrawal_by_origin_commit("commit-unknown")
            .unwrap()
            .is_none()
    );
    let rows = list(&store);
    let status = |id: &str| {
        rows.iter()
            .find(|row| row.message_id_hex == id)
            .map(|row| row.invalidation_status.clone())
    };
    assert_eq!(status("terminal"), Some(Some("LosingBranch".to_owned())));
    assert_eq!(status("live"), Some(None));
}

#[test]
fn branch_selection_withdrawal_reason_matches_the_engine_variant() {
    // TRIPWIRE, not a coupling. `BRANCH_SELECTION_WITHDRAWAL_REASON` is frozen
    // stored data: shipped databases already hold this exact string in
    // `app_events.invalidation_reason`. The app happens to produce it today by
    // `Debug`-formatting the traits variant, so a rename there would silently
    // stop matching every stored row, and this assertion is what turns that
    // silence into a build failure.
    //
    // When it fires, the fix is a DATA MIGRATION that rewrites the stored
    // column (and re-points every reader), never an edit to the constant.
    // Editing the constant to match a renamed variant makes the code
    // self-consistent while orphaning every row an earlier release wrote.
    //
    // The FFI encodes the same variant as `superseded_by_branch_selection`
    // (`group_state_invalidation_reason_tag`). That divergence is deliberate:
    // one is a durable column value, the other a wire tag.
    assert_eq!(
        format!(
            "{:?}",
            cgka_traits::engine::GroupStateInvalidationReason::SupersededByBranchSelection
        ),
        BRANCH_SELECTION_WITHDRAWAL_REASON
    );
}

/// Seed a group plus one commit row in `cgka_messages` under `commit_hex`, in
/// the stored disposition a convergence pass would have left behind.
fn seed_commit(store: &SqliteAccountStorage, group: u8, commit_hex: &str, state: MessageState) {
    use cgka_traits::storage::MessageStorage;
    let group_id = crate::base::test_support::gid(group);
    let _ = store.put_group(&crate::base::test_support::sample_group(
        group_id.clone(),
        1,
        1,
    ));
    let id = cgka_traits::types::MessageId::new(hex::decode(commit_hex).unwrap());
    let mut record = crate::base::test_support::sample_message(id, group_id, 1);
    record.state = state;
    store.put_message(&record).unwrap();
}

#[test]
fn divergence_query_reports_only_tombstones_that_disagree_with_engine_state() {
    // The crash-repair contract. `events_buf` is in-memory, so a process death
    // between the convergence apply transaction and the app projection loses a
    // withdrawal or a revalidation outright, and announce-once means no later
    // pass re-derives it. Both sides live in this one database, so the
    // divergence is always recomputable from `cgka_messages.state`.
    //
    // parked:  engine parked it, but its row is still live (withdrawal lost).
    // adopted: engine re-adopted it, row still tombstoned (revalidation lost).
    // settled: canonical commit with a live row -- agreement, no work.
    // retired: aged out to EpochInvalidated; its rows stay withdrawn forever.
    // terminal: canonical commit whose row was withdrawn for another reason,
    //           which reconciliation does not own and never revives.
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    for (row_id, commit, state) in [
        ("parked-row", "aa11", MessageState::ConvergenceDeferred),
        ("adopted-row", "bb22", MessageState::Processed),
        ("settled-row", "cc33", MessageState::Processed),
        ("retired-row", "dd44", MessageState::EpochInvalidated),
        ("terminal-row", "ee55", MessageState::Processed),
    ] {
        seed_commit(&store, 1, commit, state);
        app.record_app_event(&group_system_from_commit(
            row_id,
            "member_added",
            10,
            commit,
        ))
        .unwrap();
    }
    for commit in ["bb22", "dd44"] {
        app.invalidate_app_events_by_origin_commit(commit, BRANCH_SELECTION_WITHDRAWAL_REASON)
            .unwrap()
            .expect("seed withdrawal");
    }
    app.invalidate_app_events_by_origin_commit("ee55", "LosingBranch")
        .unwrap()
        .expect("seed withdrawal");

    let divergence = app.diverged_branch_selection_withdrawals().unwrap();
    assert_eq!(
        divergence.to_withdraw,
        vec!["aa11".to_owned()],
        "a parked commit with a live row owes the withdrawal the crash lost"
    );
    assert_eq!(
        divergence.to_revive,
        vec!["bb22".to_owned()],
        "a re-adopted commit still tombstoned owes the revalidation the crash lost,          while a retired commit stays withdrawn"
    );

    // Applying the divergence converges the account, and a second pass finds
    // nothing: the fixed-point property that lets this run on every open.
    for commit in &divergence.to_withdraw {
        app.invalidate_app_events_by_origin_commit(commit, BRANCH_SELECTION_WITHDRAWAL_REASON)
            .unwrap();
    }
    for commit in &divergence.to_revive {
        app.clear_branch_selection_withdrawal_by_origin_commit(commit)
            .unwrap();
    }
    assert!(
        app.diverged_branch_selection_withdrawals()
            .unwrap()
            .is_empty(),
        "reconciliation must be a fixed point"
    );

    let rows = list(&app);
    let status = |id: &str| {
        rows.iter()
            .find(|row| row.message_id_hex == id)
            .map(|row| row.invalidation_status.clone())
    };
    assert_eq!(
        status("parked-row"),
        Some(Some(BRANCH_SELECTION_WITHDRAWAL_REASON.to_owned()))
    );
    assert_eq!(status("adopted-row"), Some(None));
    assert_eq!(status("settled-row"), Some(None), "agreement is untouched");
    assert_eq!(
        status("retired-row"),
        Some(Some(BRANCH_SELECTION_WITHDRAWAL_REASON.to_owned())),
        "a retired commit is terminal: reconciliation must never revive it"
    );
    assert_eq!(
        status("terminal-row"),
        Some(Some("LosingBranch".to_owned())),
        "a row withdrawn for another reason stays withdrawn"
    );
}

#[test]
fn rerecording_a_live_row_updates_it_and_leaves_it_live() {
    // The common path: re-recording a row that was never invalidated still
    // refreshes its content and leaves it delivered.
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&chat("target", "alice", 1, "first"))
        .unwrap();

    store
        .record_app_event(&chat("target", "alice", 1, "reprojected"))
        .unwrap();

    let rows = list(&store);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].plaintext, "reprojected");
    assert_eq!(rows[0].invalidation_status, None);
}

#[test]
fn pagination_rejects_half_and_double_cursors() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let before_half = "timeline pagination requires before and before_message_id together";
    let after_half = "timeline pagination requires after and after_message_id together";
    let both = "timeline pagination cannot use before and after cursors together";

    for (pagination, expected) in [
        (
            TimelinePagination {
                before: Some(1),
                ..TimelinePagination::default()
            },
            before_half,
        ),
        (
            TimelinePagination {
                before_message_id: Some("a".to_owned()),
                ..TimelinePagination::default()
            },
            before_half,
        ),
        (
            TimelinePagination {
                after: Some(2),
                ..TimelinePagination::default()
            },
            after_half,
        ),
        (
            TimelinePagination {
                after_message_id: Some("b".to_owned()),
                ..TimelinePagination::default()
            },
            after_half,
        ),
        (
            TimelinePagination {
                before: Some(1),
                before_message_id: Some("a".to_owned()),
                after: Some(2),
                after_message_id: Some("b".to_owned()),
                ..TimelinePagination::default()
            },
            both,
        ),
    ] {
        let refused = store.message_timeline(TimelineMessageQuery {
            pagination,
            ..TimelineMessageQuery::default()
        });
        assert!(
            matches!(&refused, Err(StorageError::Backend(message)) if message == expected),
            "{expected}: {refused:?}"
        );
    }
}

#[test]
fn before_inclusive_cursor_keeps_window_rows_over_newer_same_second_rows() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    // Four rows; b/c/d all share second 20. A scrolled-back window ends at
    // ("b", 20); c and d are unseen newer same-second rows.
    store
        .record_app_event(&chat("a", "alice", 10, "a"))
        .unwrap();
    store
        .record_app_event(&chat("b", "alice", 20, "b"))
        .unwrap();
    store
        .record_app_event(&chat("c", "alice", 20, "c"))
        .unwrap();
    store
        .record_app_event(&chat("d", "alice", 20, "d"))
        .unwrap();

    let query = |inclusive: bool| TimelineMessageQuery {
        group_id_hex: Some("11".repeat(32)),
        search: None,
        pagination: TimelinePagination {
            before: Some(20),
            before_message_id: Some("b".to_owned()),
            before_inclusive: inclusive,
            limit: Some(2),
            ..TimelinePagination::default()
        },
        ..TimelineMessageQuery::default()
    };

    // Inclusive: the tight descending LIMIT must NOT be spent on c/d; the
    // window's own rows [a, b] come back. (Exclusive over-fetch + a later
    // trim would have blanked the window here.)
    let inclusive = store.message_timeline(query(true)).unwrap();
    assert_eq!(ids(&inclusive), ["a", "b"]);
    assert!(inclusive.has_more_after);
    assert!(!inclusive.has_more_before);

    // Exclusive (the normal paginate-backwards bound) returns rows strictly
    // older than ("b", 20) — here just [a].
    let exclusive = store.message_timeline(query(false)).unwrap();
    assert_eq!(ids(&exclusive), ["a"]);
}

fn ids(page: &TimelinePage) -> Vec<&str> {
    page.messages
        .iter()
        .map(|message| message.message_id_hex.as_str())
        .collect()
}

#[test]
fn timeline_orders_tied_timestamps_by_message_id() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&chat("bb", "alice", 5, "second"))
        .unwrap();
    store
        .record_app_event(&chat("aa", "alice", 5, "first"))
        .unwrap();

    let messages = list(&store);

    assert_eq!(
        messages
            .iter()
            .map(|message| message.message_id_hex.as_str())
            .collect::<Vec<_>>(),
        vec!["aa", "bb"]
    );
}

#[test]
fn group_timeline_order_is_stable_across_delayed_system_projection() {
    fn history(system_observed_at: [u64; 3]) -> SqliteAccountStorage {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let mut system_seven = group_system("system-7a", "member_added", system_observed_at[0]);
        system_seven.source_epoch = Some(7);
        store.app_storage().record_app_event(&system_seven).unwrap();
        let mut system_seven_second =
            group_system("system-7b", "group_name_changed", system_observed_at[1]);
        system_seven_second.source_epoch = Some(7);
        store
            .app_storage()
            .record_app_event(&system_seven_second)
            .unwrap();

        let mut message_seven = chat("message-7", "alice", 200, "epoch seven");
        message_seven.source_epoch = Some(7);
        store
            .app_storage()
            .record_app_event(&message_seven)
            .unwrap();

        let mut system_eight = group_system("system-8", "member_removed", system_observed_at[2]);
        system_eight.source_epoch = Some(8);
        store.app_storage().record_app_event(&system_eight).unwrap();

        // The authenticated app timestamp may move backwards across senders or
        // devices. Epoch boundaries, not wall-clock coincidence, establish the
        // durable relative order.
        let mut message_eight = chat("message-8", "bob", 150, "epoch eight");
        message_eight.source_epoch = Some(8);
        store
            .app_storage()
            .record_app_event(&message_eight)
            .unwrap();
        store
    }

    let online = history([100, 101, 300]);
    // Catch-up observes the same epoch-seven system rows in the opposite local
    // timestamp order. Their deterministic ids still decide their order.
    let delayed = history([901, 900, 902]);
    let ids = |store: &SqliteAccountStorage| {
        list(&store.app_storage())
            .into_iter()
            .map(|message| message.message_id_hex)
            .collect::<Vec<_>>()
    };
    let expected = vec![
        "system-7a",
        "system-7b",
        "message-7",
        "system-8",
        "message-8",
    ];

    assert_eq!(ids(&online), expected);
    assert_eq!(ids(&delayed), expected);
}

#[test]
fn virtual_order_columns_match_the_rust_canonical_key() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let mut legacy = chat("legacy", "alice", 400, "legacy");
    legacy.source_epoch = None;
    app.record_app_event(&legacy).unwrap();

    let mut pending = chat("pending", "local", 500, "pending");
    pending.source_message_id_hex = None;
    pending.source_epoch = None;
    pending.direction = "sent".to_owned();
    app.record_app_event(&pending).unwrap();

    let mut system = group_system("system", "member_added", 900);
    system.source_epoch = Some(7);
    app.record_app_event(&system).unwrap();

    let mut authenticated = chat("authenticated", "bob", 300, "authenticated");
    authenticated.source_epoch = Some(7);
    app.record_app_event(&authenticated).unwrap();

    let expected = [&legacy, &pending, &system, &authenticated]
        .into_iter()
        .map(|event| {
            let key = canonical_timeline_order_key(
                event.source_message_id_hex.as_deref(),
                event.source_epoch,
                None,
                event.kind,
                event.recorded_at,
                0,
                &event.message_id_hex,
            );
            (
                event.message_id_hex.clone(),
                i64::from(key.0),
                i64::try_from(key.1).unwrap(),
                i64::from(key.2),
                i64::try_from(key.3).unwrap(),
            )
        })
        .collect::<Vec<_>>();

    let conn = store.lock().unwrap();
    let actual = conn
        .prepare(
            "SELECT message_id_hex, timeline_order_class, timeline_order_primary,
                    timeline_order_phase, timeline_order_at
             FROM message_timeline
             ORDER BY message_id_hex",
        )
        .unwrap()
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
            ))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let mut expected = expected;
    expected.sort_by(|left, right| left.0.cmp(&right.0));
    assert_eq!(actual, expected);

    conn.execute(
        "UPDATE message_timeline
         SET invalidation_status = 'local_publish_failed'
         WHERE message_id_hex = 'pending'",
        [],
    )
    .unwrap();
    let failed_class: i64 = conn
        .query_row(
            "SELECT timeline_order_class FROM message_timeline
             WHERE message_id_hex = 'pending'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(failed_class, 2);
    drop(conn);

    let head = app
        .message_timeline(TimelineMessageQuery {
            group_id_hex: Some("11".repeat(32)),
            pagination: TimelinePagination {
                limit: Some(2),
                ..TimelinePagination::default()
            },
            ..TimelineMessageQuery::default()
        })
        .unwrap();
    assert_eq!(head.messages.last().unwrap().message_id_hex, "pending");
    assert_eq!(
        head.messages.last().unwrap().invalidation_status.as_deref(),
        Some("local_publish_failed")
    );
}

#[test]
fn authenticated_kind_1210_message_does_not_establish_an_epoch_boundary() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let mut chat = chat("chat", "alice", 100, "before explicit system message");
    chat.source_epoch = Some(7);
    store.record_app_event(&chat).unwrap();
    let mut explicit_system = group_system("explicit-system", "custom", 200);
    explicit_system.source_message_id_hex = Some("source-explicit-system".to_owned());
    explicit_system.source_epoch = Some(7);
    explicit_system.direction = "received".to_owned();
    store.record_app_event(&explicit_system).unwrap();

    assert_eq!(
        list(&store)
            .into_iter()
            .map(|message| message.message_id_hex)
            .collect::<Vec<_>>(),
        ["chat", "explicit-system"]
    );
}

#[test]
fn group_timeline_pagination_uses_canonical_epoch_cursor() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let mut system_seven = group_system("system-7", "member_added", 100);
    system_seven.source_epoch = Some(7);
    store.record_app_event(&system_seven).unwrap();
    let mut message_seven = chat("message-7", "alice", 200, "epoch seven");
    message_seven.source_epoch = Some(7);
    store.record_app_event(&message_seven).unwrap();
    let mut system_eight = group_system("system-8", "member_removed", 300);
    system_eight.source_epoch = Some(8);
    store.record_app_event(&system_eight).unwrap();
    let mut message_eight = chat("message-8", "bob", 150, "epoch eight");
    message_eight.source_epoch = Some(8);
    store.record_app_event(&message_eight).unwrap();

    let page = |pagination| {
        store
            .message_timeline(TimelineMessageQuery {
                group_id_hex: Some("11".repeat(32)),
                pagination,
                ..TimelineMessageQuery::default()
            })
            .unwrap()
    };
    let older = page(TimelinePagination {
        before: Some(300),
        before_message_id: Some("system-8".to_owned()),
        limit: Some(2),
        ..TimelinePagination::default()
    });
    let newer = page(TimelinePagination {
        after: Some(200),
        after_message_id: Some("message-7".to_owned()),
        limit: Some(2),
        ..TimelinePagination::default()
    });

    assert_eq!(ids(&older), ["system-7", "message-7"]);
    assert_eq!(ids(&newer), ["system-8", "message-8"]);
}

#[test]
fn group_timeline_pagination_resolves_reprojected_system_cursor_by_stable_id() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let mut system_seven = group_system("system-7", "member_added", 100);
    system_seven.source_epoch = Some(7);
    store.record_app_event(&system_seven).unwrap();
    let mut message_seven = chat("message-7", "alice", 200, "epoch seven");
    message_seven.source_epoch = Some(7);
    store.record_app_event(&message_seven).unwrap();
    let mut system_eight = group_system("system-8", "member_removed", 300);
    system_eight.source_epoch = Some(8);
    store.record_app_event(&system_eight).unwrap();
    let mut message_eight = chat("message-8", "bob", 150, "epoch eight");
    message_eight.source_epoch = Some(8);
    store.record_app_event(&message_eight).unwrap();

    // Reprocessing the same deterministic system row updates its local
    // observation timestamp after a client has already retained the old cursor.
    system_eight.recorded_at = 900;
    system_eight.received_at = 900;
    store.record_app_event(&system_eight).unwrap();

    let older = store
        .message_timeline(TimelineMessageQuery {
            group_id_hex: Some("11".repeat(32)),
            pagination: TimelinePagination {
                before: Some(300),
                before_message_id: Some("system-8".to_owned()),
                limit: Some(2),
                ..TimelinePagination::default()
            },
            ..TimelineMessageQuery::default()
        })
        .unwrap();

    assert_eq!(ids(&older), ["system-7", "message-7"]);
}

#[test]
fn group_timeline_pagination_rejects_missing_canonical_cursor() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let mut message = chat("message-7", "alice", 200, "epoch seven");
    message.source_epoch = Some(7);
    store.record_app_event(&message).unwrap();

    let result = store.message_timeline(TimelineMessageQuery {
        group_id_hex: Some("11".repeat(32)),
        pagination: TimelinePagination {
            before: Some(300),
            before_message_id: Some("pruned-system-8".to_owned()),
            limit: Some(2),
            ..TimelinePagination::default()
        },
        ..TimelineMessageQuery::default()
    });

    assert!(matches!(result, Err(StorageError::TimelineCursorExpired)));
}

#[test]
fn wall_clock_timeline_query_orders_by_sender_time() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let mut system_seven = group_system("system-7", "member_added", 100);
    system_seven.source_epoch = Some(7);
    store.record_app_event(&system_seven).unwrap();
    let mut message_seven = chat("message-7", "alice", 200, "epoch seven");
    message_seven.source_epoch = Some(7);
    store.record_app_event(&message_seven).unwrap();
    let mut system_eight = group_system("system-8", "member_removed", 300);
    system_eight.source_epoch = Some(8);
    store.record_app_event(&system_eight).unwrap();
    let mut message_eight = chat("message-8", "bob", 150, "epoch eight");
    message_eight.source_epoch = Some(8);
    store.record_app_event(&message_eight).unwrap();

    let page = store
        .message_timeline_by_wall_clock(TimelineMessageQuery {
            group_id_hex: Some("11".repeat(32)),
            pagination: TimelinePagination {
                before: Some(300),
                before_message_id: Some("system-8".to_owned()),
                limit: Some(2),
                ..TimelinePagination::default()
            },
            ..TimelineMessageQuery::default()
        })
        .unwrap();

    assert_eq!(ids(&page), ["message-8", "message-7"]);

    assert_eq!(
        list(&store)
            .iter()
            .map(|row| row.message_id_hex.as_str())
            .collect::<Vec<_>>(),
        ["system-7", "message-7", "system-8", "message-8"]
    );
    for (pagination, expected) in [
        (
            TimelinePagination::default(),
            vec!["system-7", "message-8", "message-7", "system-8"],
        ),
        (
            TimelinePagination {
                after: Some(150),
                after_message_id: Some("message-8".into()),
                ..Default::default()
            },
            vec!["message-7", "system-8"],
        ),
        (
            TimelinePagination {
                before: Some(150),
                before_message_id: Some("message-8".into()),
                before_inclusive: true,
                ..Default::default()
            },
            vec!["system-7", "message-8"],
        ),
    ] {
        let search_page = store
            .message_timeline(TimelineMessageQuery {
                group_id_hex: Some("11".repeat(32)),
                search_wall_clock: true,
                pagination,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(ids(&search_page), expected);
    }
}

#[test]
fn orphan_reaction_applies_when_target_arrives() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&reaction("reaction-1", "bob", "target", 1, "+"))
        .unwrap();
    store
        .record_app_event(&chat("target", "alice", 2, "hello"))
        .unwrap();

    let message = list(&store).pop().unwrap();

    assert_eq!(
        message.reactions.by_emoji.get("+").cloned(),
        Some(vec!["bob".to_owned()])
    );
}

#[test]
fn reply_preview_is_hydrated_even_when_parent_is_outside_page() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let mut parent = chat("parent", "alice", 1, "the original");
    parent.source_epoch = Some(5);
    parent.tags = vec![vec![
        "imeta".to_owned(),
        "v encrypted-media-v1".to_owned(),
        "m image/png".to_owned(),
        "filename diagram.png".to_owned(),
    ]];
    store
        .record_app_event_with_retention(
            &parent,
            Some(AppMessageRetentionDecision::new(parent.recorded_at, 300)),
        )
        .unwrap();
    // Same epoch, so the page orders the two by time and the reply is newest.
    let mut child = reply("reply", "bob", "parent", 2, "answer");
    child.source_epoch = Some(5);
    store.record_app_event(&child).unwrap();

    let page = store
        .message_timeline(TimelineMessageQuery {
            group_id_hex: Some("11".repeat(32)),
            pagination: TimelinePagination {
                limit: Some(1),
                ..TimelinePagination::default()
            },
            ..TimelineMessageQuery::default()
        })
        .unwrap();

    assert_eq!(page.messages.len(), 1);
    let message = &page.messages[0];
    assert_eq!(message.message_id_hex, "reply");
    assert_eq!(message.reply_to_message_id_hex.as_deref(), Some("parent"));
    let preview = message.reply_preview.as_ref().expect("reply preview");
    assert_eq!(preview.message_id_hex, "parent");
    assert_eq!(preview.sender, "alice");
    assert_eq!(preview.plaintext, "the original");
    assert!(!preview.deleted);
    assert_eq!(preview.source_epoch, Some(5));
    assert_eq!(preview.retention_seconds, Some(300));
    assert_eq!(preview.retention_expires_at, Some(301));
    let parent_row = store
        .timeline_message(&"11".repeat(32), "parent")
        .unwrap()
        .unwrap();
    assert!(parent_row.media.is_some());
    assert_eq!(preview.media, parent_row.media);
}

#[test]
fn corrupt_media_json_is_preserved_without_failing_the_page_or_reply_query() {
    // mdk#1787: a media column that no longer parses is corruption, not "no
    // media". The row and its siblings must still load, the text must remain,
    // and the container must reach the app layer as a diagnostic (a JSON
    // string) so the projection can report one undecodable attachment.
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let group_id = "11".repeat(32);
    let mut parent = chat("parent", "alice", 1, "look at this");
    parent.tags = vec![vec![
        "imeta".to_owned(),
        "v encrypted-media-v1".to_owned(),
        "m image/png".to_owned(),
        "filename diagram.png".to_owned(),
    ]];
    app.record_app_event(&parent).unwrap();
    app.record_app_event(&reply("reply", "bob", "parent", 2, "answer"))
        .unwrap();
    app.record_app_event(&chat("healthy", "carol", 3, "unrelated"))
        .unwrap();
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE message_timeline SET media_json = '{not-json'
             WHERE group_id_hex = ?1 AND message_id_hex = 'parent'",
            params![&group_id],
        )
        .unwrap();

    let page = app
        .message_timeline(TimelineMessageQuery {
            group_id_hex: Some(group_id),
            ..TimelineMessageQuery::default()
        })
        .expect("a corrupt media column must not fail the page query");

    assert_eq!(page.messages.len(), 3);
    let by_id = |id: &str| {
        page.messages
            .iter()
            .find(|message| message.message_id_hex == id)
            .unwrap()
    };
    let corrupt = by_id("parent");
    assert_eq!(corrupt.plaintext, "look at this");
    assert_eq!(
        corrupt.media,
        Some(serde_json::Value::String("{not-json".to_owned()))
    );
    let preview = by_id("reply")
        .reply_preview
        .as_ref()
        .expect("reply preview");
    assert_eq!(preview.plaintext, "look at this");
    assert_eq!(
        preview.media,
        Some(serde_json::Value::String("{not-json".to_owned()))
    );
    assert!(by_id("healthy").media.is_none());
}

#[test]
fn record_app_event_returns_projection_shaped_reply_delta() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&chat("parent", "alice", 1, "the original"))
        .unwrap();

    let update = store
        .record_app_event(&reply("reply", "bob", "parent", 2, "answer"))
        .unwrap();

    assert_eq!(update.group_id_hex, "11".repeat(32));
    assert_eq!(update.messages.len(), 1);
    let message = &update.messages[0];
    assert_eq!(message.message_id_hex, "reply");
    assert_eq!(
        message
            .reply_preview
            .as_ref()
            .map(|preview| preview.message_id_hex.as_str()),
        Some("parent")
    );
}

#[test]
fn custom_kind_event_with_e_tag_still_projects_as_standalone_row() {
    // An app-defined kind may carry `e` tags for its own semantics; unlike a
    // kind-7 reaction or kind-5 delete it must not fold onto the referenced
    // message — it stays a standalone timeline row.
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&chat("target", "alice", 1, "hello"))
        .unwrap();
    let mut event = chat("custom", "bob", 2, "payload");
    event.kind = 30078;
    event.tags = vec![vec!["e".to_owned(), "target".to_owned()]];

    let update = store.record_app_event(&event).unwrap();

    assert!(matches!(
        update.changes.as_slice(),
        [TimelineMessageChange::Upsert {
            trigger: TimelineUpdateTrigger::CustomEvent,
            message,
        }] if message.message_id_hex == "custom"
            && message.kind == 30078
            && message.plaintext == "payload"
            && message.tags == vec![vec!["e".to_owned(), "target".to_owned()]]
    ));
    let messages = list(&store);
    assert_eq!(
        messages
            .iter()
            .map(|message| message.message_id_hex.as_str())
            .collect::<Vec<_>>(),
        vec!["target", "custom"]
    );
    // The `e` tag is app-owned semantics, not an MDK reply: no reply linkage,
    // no hydrated preview.
    let custom = &messages[1];
    assert_eq!(custom.reply_to_message_id_hex, None);
    assert!(custom.reply_preview.is_none());
}

#[test]
fn nip22_comment_in_timeline() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let mut comment = chat("comment", "alice", 2, "original");
    comment.kind = NIP22_COMMENT_KIND;
    comment.tags = vec![
        vec!["k".into(), "9".into()],
        vec!["e".into(), "issue".into()],
        vec!["q".into(), "quote".into()],
        vec![
            "imeta".into(),
            "url https://example.com/image.png".into(),
            "m image/png".into(),
        ],
    ];
    let group = &comment.group_id_hex;
    store
        .record_app_event(&chat("issue", "bob", 1, "parent"))
        .unwrap();
    store
        .record_app_event(&chat("quote", "carol", 1, "quoted"))
        .unwrap();
    let update = store.record_app_event(&comment).unwrap();
    let row = &update.messages[0];
    assert_eq!(row.kind, NIP22_COMMENT_KIND);
    assert_eq!(row.reply_to_message_id_hex.as_deref(), Some("issue"));
    assert_eq!(row.reply_preview.as_ref().unwrap().plaintext, "parent");
    assert_eq!(row.media, Some(json!({ "imeta": [comment.tags[3]] })));

    store
        .record_app_event(&edit("edit", "alice", "comment", 3, "updated"))
        .unwrap();
    store
        .record_app_event(&edit("forged", "bob", "comment", 4, "forged"))
        .unwrap();
    store
        .record_app_event(&reaction("react", "bob", "comment", 5, "+"))
        .unwrap();
    for rebuild in [false, true] {
        if rebuild {
            store.rebuild_message_timeline_for_group(group).unwrap();
        }
        let row = store.timeline_message(group, "comment").unwrap().unwrap();
        assert_eq!(row.plaintext, "updated");
        assert_eq!(row.edit.as_ref().unwrap().edit_count, 1);
        assert_eq!(
            row.edit.as_ref().unwrap().latest_edit_message_id_hex,
            "edit"
        );
        assert_eq!(row.reply_to_message_id_hex.as_deref(), Some("issue"));
        assert_eq!(row.media, Some(json!({ "imeta": [comment.tags[3]] })));
        assert_eq!(
            row.reactions.by_emoji,
            BTreeMap::from([("+".into(), vec!["bob".into()])])
        );
        let history = store
            .message_edit_history(group, "comment", None, 10)
            .unwrap();
        assert_eq!(
            history.versions,
            vec![TimelineEditVersion {
                message_id_hex: "edit".into(),
                edited_at: 3,
                plaintext: "updated".into(),
            }]
        );
        assert!(!history.has_more_before);
    }

    store
        .record_app_event(&delete("unauthorized", "bob", "comment", 6))
        .unwrap();
    assert!(
        !store
            .timeline_message(group, "comment")
            .unwrap()
            .unwrap()
            .deleted
    );
    store
        .record_app_event(&delete("delete", "alice", "comment", 7))
        .unwrap();
    let deleted = store.timeline_message(group, "comment").unwrap().unwrap();
    assert!(deleted.deleted);
    assert!(deleted.plaintext.is_empty());
    assert!(deleted.edit.is_none());
    assert!(
        store
            .message_edit_history(group, "comment", None, 10)
            .unwrap()
            .versions
            .is_empty()
    );
    store.rebuild_message_timeline_for_group(group).unwrap();
    assert_eq!(
        store.timeline_message(group, "comment").unwrap().unwrap(),
        deleted
    );
}

/// The thread-message contract fixtures every White Noise client shares:
/// each wire form projects one reply target and one thread placement, in
/// live projection, after a rebuild and once deleted.
#[test]
fn thread_message_fixtures_project_reply_target_and_thread() {
    #[derive(serde::Deserialize)]
    struct Fixture {
        events: Vec<FixtureEvent>,
    }
    #[derive(serde::Deserialize)]
    struct FixtureEvent {
        name: String,
        id: String,
        kind: u64,
        tags: Vec<Vec<String>>,
        expect: Expect,
    }
    #[derive(serde::Deserialize)]
    struct Expect {
        reply_to: Option<String>,
        thread: Option<ExpectThread>,
        reply_preview_thread: Option<ExpectThread>,
    }
    #[derive(serde::Deserialize)]
    struct ExpectThread {
        root: String,
        parent: String,
    }
    fn thread(expect: Option<&ExpectThread>) -> Option<TimelineThreadRef> {
        expect.map(|thread| TimelineThreadRef {
            root_message_id_hex: thread.root.clone(),
            parent_message_id_hex: thread.parent.clone(),
        })
    }

    let fixture: Fixture =
        serde_json::from_str(include_str!("../../../fixtures/thread-messages.json")).unwrap();
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    for (at, event) in (1..).zip(&fixture.events) {
        let mut stored = chat(&event.id, "alice", at, &event.name);
        stored.kind = event.kind;
        stored.tags = event.tags.clone();
        let update = store.record_app_event(&stored).unwrap();
        // A new thread message reaches live subscribers as new chat.
        let own_trigger = update.changes.iter().find_map(|change| match change {
            TimelineMessageChange::Upsert { trigger, message }
                if message.message_id_hex == event.id =>
            {
                Some(trigger.clone())
            }
            _ => None,
        });
        if event.kind == NIP22_COMMENT_KIND {
            let expected = if event.expect.reply_to.is_some() {
                TimelineUpdateTrigger::NewMessage
            } else {
                TimelineUpdateTrigger::CustomEvent
            };
            assert_eq!(own_trigger, Some(expected), "{}", event.name);
        }
    }
    let group = "11".repeat(32);
    // A deleted row reads with its tags masked; its place in the thread stays.
    for (pass, rebuild, deleted) in [(0, false, false), (1, true, false), (2, false, true)] {
        if rebuild {
            store.rebuild_message_timeline_for_group(&group).unwrap();
        }
        if deleted {
            for (at, event) in (100..).zip(&fixture.events) {
                let delete_id = format!("delete-{}", event.id);
                store
                    .record_app_event(&delete(&delete_id, "alice", &event.id, at))
                    .unwrap();
            }
        }
        for event in &fixture.events {
            let row = store.timeline_message(&group, &event.id).unwrap().unwrap();
            assert_eq!(row.deleted, deleted, "{}", event.name);
            let context = format!("{} (pass {pass})", event.name);
            assert_eq!(
                row.reply_to_message_id_hex, event.expect.reply_to,
                "{context}"
            );
            assert_eq!(
                row.thread,
                thread(event.expect.thread.as_ref()),
                "{context}"
            );
            if let Some(expected) = &event.expect.reply_preview_thread {
                assert_eq!(
                    row.reply_preview
                        .as_ref()
                        .and_then(|preview| preview.thread.clone()),
                    thread(Some(expected)),
                    "{context}"
                );
            }
            // A preview places its message exactly as that message's own row.
            if let Some(preview) = &row.reply_preview {
                let target = fixture
                    .events
                    .iter()
                    .find(|target| target.id == preview.message_id_hex)
                    .unwrap();
                assert_eq!(
                    preview.reply_to_message_id_hex, target.expect.reply_to,
                    "{context}"
                );
                assert_eq!(
                    preview.thread,
                    thread(target.expect.thread.as_ref()),
                    "{context}"
                );
            }
            if event.id == "linux-media" {
                assert_eq!(
                    row.media.is_some(),
                    !deleted,
                    "a thread message keeps its media"
                );
            }
        }
    }
}

/// Reading a thread and sending into it agree on the root at the deepest
/// legacy chain the read walk follows: the send-side walk starts one row
/// lower, at the parent itself.
#[test]
fn root_hint_reaches_as_far_as_the_read_walk() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let group = "11".repeat(32);
    let comment = |id: &str, at, tags: &[&[&str]]| {
        let mut event = chat(id, "alice", at, id);
        event.kind = NIP22_COMMENT_KIND;
        event.tags = tags
            .iter()
            .map(|tag| tag.iter().map(|value| (*value).to_owned()).collect())
            .collect();
        event
    };
    store
        .record_app_event(&comment(
            "named",
            1,
            &[
                &["E", "gone"],
                &["K", "9"],
                &["P", "bob"],
                &["e", "gone"],
                &["k", "9"],
            ],
        ))
        .unwrap();
    let mut parent = "named".to_owned();
    for depth in 1..=64 {
        let id = format!("legacy-{depth}");
        store
            .record_app_event(&comment(&id, depth + 1, &[&["e", &parent], &["k", "1111"]]))
            .unwrap();
        parent = id;
    }
    let row = store.timeline_message(&group, &parent).unwrap().unwrap();
    assert_eq!(row.thread.unwrap().root_message_id_hex, "gone");
    assert_eq!(
        store.thread_root_hint(&group, &parent, "gone").unwrap(),
        Some((9, "bob".to_owned()))
    );
}

#[test]
fn unmarked_comments_stay_custom() {
    for kind_tag in [None, Some("invalid")] {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let mut comment = chat("custom", "alice", 1, "original");
        comment.kind = NIP22_COMMENT_KIND;
        comment.tags = vec![
            vec!["E".into(), "parent".into()],
            vec!["imeta".into(), "url https://example.com/image.png".into()],
        ];
        if let Some(kind) = kind_tag {
            comment.tags.push(vec!["k".into(), kind.into()]);
        }
        store.record_app_event(&comment).unwrap();
        store
            .record_app_event(&edit("edit", "alice", "custom", 2, "ignored"))
            .unwrap();
        for rebuild in [false, true] {
            if rebuild {
                store
                    .rebuild_message_timeline_for_group(&comment.group_id_hex)
                    .unwrap();
            }
            let row = store
                .timeline_message(&comment.group_id_hex, "custom")
                .unwrap()
                .unwrap();
            assert_eq!(row.plaintext, "original");
            assert_eq!(row.reply_to_message_id_hex, None);
            assert!(row.media.is_none());
            assert!(row.edit.is_none());
            assert!(
                store
                    .message_edit_history(&comment.group_id_hex, "custom", None, 10)
                    .unwrap()
                    .versions
                    .is_empty()
            );
        }
    }
}

#[test]
fn recording_new_message_does_not_delete_existing_timeline_rows() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    app.record_app_event(&chat("first", "alice", 1, "hello"))
        .unwrap();
    fail_on_timeline_delete(&store);

    let update = app
        .record_app_event(&chat("second", "alice", 2, "again"))
        .unwrap();

    assert!(matches!(
        update.changes.as_slice(),
        [TimelineMessageChange::Upsert {
            trigger: TimelineUpdateTrigger::NewMessage,
            message,
        }] if message.message_id_hex == "second"
    ));
    assert_eq!(
        list(&app)
            .iter()
            .map(|message| message.message_id_hex.as_str())
            .collect::<Vec<_>>(),
        vec!["first", "second"]
    );
}

#[test]
fn re_recording_message_does_not_delete_existing_timeline_rows() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    app.record_app_event(&chat("message", "alice", 1, "hello"))
        .unwrap();
    fail_on_timeline_delete(&store);

    let update = app
        .record_app_event(&chat("message", "alice", 1, "hello"))
        .unwrap();

    assert!(matches!(
        update.changes.as_slice(),
        [TimelineMessageChange::Upsert {
            trigger: TimelineUpdateTrigger::NewMessage,
            message,
        }] if message.message_id_hex == "message"
    ));
    assert_eq!(list(&app).len(), 1);
}

#[test]
fn reaction_event_reprojects_target_without_full_timeline_rebuild() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    app.record_app_event(&chat("target", "alice", 1, "hello"))
        .unwrap();
    app.record_app_event(&chat("unrelated", "alice", 1, "keep me"))
        .unwrap();
    fail_on_timeline_delete(&store);

    let mut event = reaction("reaction-1", "bob", "target", 2, "+");
    event.tags.push(vec!["e".into(), "unrelated".into()]);
    let update = app.record_app_event(&event).unwrap();
    let group = "11".repeat(32);
    assert!(
        app.timeline_message(&group, "unrelated")
            .unwrap()
            .unwrap()
            .reactions
            .user_reactions
            .is_empty(),
        "a second e tag cannot count the reaction again"
    );

    assert!(matches!(
        update.changes.as_slice(),
        [TimelineMessageChange::Upsert {
            trigger: TimelineUpdateTrigger::ReactionAdded,
            message,
        }] if message.message_id_hex == "target"
    ));
    store
        .lock()
        .unwrap()
        .execute_batch("DROP TRIGGER panic_message_timeline_delete")
        .unwrap();
    app.rebuild_message_timeline_for_group(&group).unwrap();
    assert!(
        app.timeline_message(&group, "unrelated")
            .unwrap()
            .unwrap()
            .reactions
            .user_reactions
            .is_empty()
    );
    assert_eq!(
        app.timeline_message(&group, "target")
            .unwrap()
            .unwrap()
            .reactions
            .user_reactions
            .len(),
        1
    );
}

#[test]
fn delete_event_reprojects_target_without_full_timeline_rebuild() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    app.record_app_event(&chat("target", "alice", 1, "hello"))
        .unwrap();
    app.record_app_event(&chat("unrelated", "alice", 1, "keep me"))
        .unwrap();
    fail_on_timeline_delete(&store);

    let update = app
        .record_app_event(&delete("delete-message", "alice", "target", 2))
        .unwrap();

    assert!(matches!(
        update.changes.as_slice(),
        [TimelineMessageChange::Upsert {
            trigger: TimelineUpdateTrigger::MessageDeleted,
            message,
        }] if message.message_id_hex == "target" && message.deleted
    ));
}

#[test]
fn edit_event_reprojects_target_without_full_timeline_rebuild() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    app.record_app_event(&chat("target", "alice", 1, "hello"))
        .unwrap();
    app.record_app_event(&chat("unrelated", "alice", 1, "keep me"))
        .unwrap();
    fail_on_timeline_delete(&store);

    let update = app
        .record_app_event(&edit("edit-1", "alice", "target", 2, "edited"))
        .unwrap();

    let changed_ids = update
        .changes
        .iter()
        .map(|change| match change {
            TimelineMessageChange::Upsert { message, .. } => message.message_id_hex.as_str(),
            TimelineMessageChange::Remove { message_id_hex, .. } => message_id_hex.as_str(),
        })
        .collect::<Vec<_>>();
    assert!(!changed_ids.contains(&"edit-1"));
    assert!(changed_ids.contains(&"target"));
    let target = app
        .timeline_message(&"11".repeat(32), "target")
        .unwrap()
        .unwrap();
    assert_eq!(target.plaintext, "edited");
}

#[test]
fn re_recording_reaction_does_not_full_rebuild() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    app.record_app_event(&chat("target", "alice", 1, "hello"))
        .unwrap();
    app.record_app_event(&reaction("reaction-1", "bob", "target", 2, "+"))
        .unwrap();
    fail_on_timeline_delete(&store);

    let update = app
        .record_app_event(&reaction("reaction-1", "bob", "target", 2, "+"))
        .unwrap();

    assert!(matches!(
        update.changes.as_slice(),
        [TimelineMessageChange::Upsert {
            trigger: TimelineUpdateTrigger::ReactionAdded,
            message,
        }] if message.message_id_hex == "target"
    ));
    assert_eq!(modifier_edge_count(&store, "reaction-1"), 1);
    assert_eq!(
        list(&app).pop().unwrap().reactions.user_reactions.len(),
        1,
        "the reaction must appear exactly once after an upsert"
    );
}

#[test]
fn re_targeting_reaction_reprojects_old_and_new_targets() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    app.record_app_event(&chat("old-target", "alice", 1, "old"))
        .unwrap();
    app.record_app_event(&chat("new-target", "alice", 1, "new"))
        .unwrap();
    app.record_app_event(&reaction("reaction-1", "bob", "old-target", 2, "+"))
        .unwrap();
    fail_on_timeline_delete(&store);

    let update = app
        .record_app_event(&reaction("reaction-1", "bob", "new-target", 3, "+"))
        .unwrap();

    let changed_ids = update
        .changes
        .iter()
        .map(|change| match change {
            TimelineMessageChange::Upsert { message, .. } => message.message_id_hex.as_str(),
            TimelineMessageChange::Remove { message_id_hex, .. } => message_id_hex.as_str(),
        })
        .collect::<Vec<_>>();
    assert!(changed_ids.contains(&"old-target"));
    assert!(changed_ids.contains(&"new-target"));

    let changed_triggers = update
        .changes
        .iter()
        .filter_map(|change| match change {
            TimelineMessageChange::Upsert { trigger, message } => {
                Some((message.message_id_hex.as_str(), trigger))
            }
            TimelineMessageChange::Remove { .. } => None,
        })
        .collect::<Vec<_>>();
    assert!(changed_triggers.contains(&("old-target", &TimelineUpdateTrigger::ReactionRemoved)));
    assert!(changed_triggers.contains(&("new-target", &TimelineUpdateTrigger::ReactionAdded)));

    let messages = list(&app);
    let old_target = messages
        .iter()
        .find(|message| message.message_id_hex == "old-target")
        .unwrap();
    assert!(old_target.reactions.user_reactions.is_empty());
    let new_target = messages
        .iter()
        .find(|message| message.message_id_hex == "new-target")
        .unwrap();
    assert_eq!(new_target.reactions.user_reactions.len(), 1);
}

#[test]
fn upserting_modifier_as_non_modifier_clears_stale_edges() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    app.record_app_event(&chat("target", "alice", 1, "hello"))
        .unwrap();
    app.record_app_event(&reaction("reaction-1", "bob", "target", 2, "+"))
        .unwrap();
    assert_eq!(modifier_edge_count(&store, "reaction-1"), 1);
    fail_on_timeline_delete(&store);

    let update = app
        .record_app_event(&chat("reaction-1", "bob", 3, "not a reaction"))
        .unwrap();

    assert_eq!(modifier_edge_count(&store, "reaction-1"), 0);
    let messages = list(&app);
    let target = messages
        .iter()
        .find(|message| message.message_id_hex == "target")
        .unwrap();
    assert!(target.reactions.user_reactions.is_empty());
    assert!(update.changes.iter().any(|change| {
        matches!(
            change,
            TimelineMessageChange::Upsert {
                trigger: TimelineUpdateTrigger::ReactionRemoved,
                message,
            } if message.message_id_hex == "target"
        )
    }));
}

#[test]
fn parent_arrival_updates_existing_reply_preview_delta() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&reply("reply", "bob", "parent", 1, "answer"))
        .unwrap();

    let update = store
        .record_app_event(&chat("parent", "alice", 2, "the original"))
        .unwrap();

    let reply_change = update
        .changes
        .iter()
        .find_map(|change| match change {
            TimelineMessageChange::Upsert { trigger, message }
                if message.message_id_hex == "reply" =>
            {
                Some((trigger, message))
            }
            _ => None,
        })
        .expect("reply preview change");
    assert_eq!(reply_change.0, &TimelineUpdateTrigger::ReplyPreviewChanged);
    assert_eq!(
        reply_change
            .1
            .reply_preview
            .as_ref()
            .map(|preview| preview.message_id_hex.as_str()),
        Some("parent")
    );
}

#[test]
fn delete_requires_target_author_and_keeps_tombstone() {
    // Honored deletes apply in `(recorded_at, id)` order and the last one names
    // the tombstone, so the forged delete comes later: honoring it would show.
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&delete("bad-delete", "mallory", "target", 3))
        .unwrap();
    store
        .record_app_event(&delete("good-delete", "alice", "target", 2))
        .unwrap();
    store
        .record_app_event(&chat("target", "alice", 4, "secret"))
        .unwrap();

    let message = list(&store).pop().unwrap();

    assert!(message.deleted);
    assert_eq!(
        message.deleted_by_message_id_hex.as_deref(),
        Some("good-delete")
    );
    assert_eq!(message.plaintext, "");
}

#[test]
fn retired_stream_start_has_no_row_and_stream_final_is_plain_chat() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let start = StoredAppEvent {
        group_id_hex: "11".repeat(32),
        message_id_hex: "start".to_owned(),
        source_message_id_hex: Some("source-start".to_owned()),
        source_epoch: None,
        direction: "received".to_owned(),
        sender: "agent".to_owned(),
        plaintext: String::new(),
        kind: MARMOT_APP_EVENT_KIND_AGENT_STREAM_START,
        tags: vec![vec!["stream".to_owned(), "aa".repeat(32)]],
        recorded_at: 1,
        received_at: 1,
        origin_commit_id: None,
        moderation_grant: false,
    };
    let final_event = StoredAppEvent {
        message_id_hex: "final".to_owned(),
        source_message_id_hex: Some("source-final".to_owned()),
        plaintext: "done".to_owned(),
        kind: MARMOT_APP_EVENT_KIND_CHAT,
        tags: vec![
            vec!["stream".to_owned(), "aa".repeat(32)],
            vec!["stream-start".to_owned(), "start".to_owned()],
        ],
        recorded_at: 2,
        received_at: 2,
        ..start.clone()
    };

    let update = store.record_app_event(&start).unwrap();
    assert!(update.messages.is_empty());
    assert!(update.changes.is_empty());
    let update = store.record_app_event(&final_event).unwrap();
    assert!(matches!(
        update.changes.as_slice(),
        [TimelineMessageChange::Upsert { trigger: TimelineUpdateTrigger::NewMessage, message }]
            if message.message_id_hex == "final"
    ));

    let messages = list(&store);
    assert_eq!(
        messages
            .iter()
            .map(|message| (
                message.message_id_hex.as_str(),
                message.kind,
                message.plaintext.as_str()
            ))
            .collect::<Vec<_>>(),
        [("final", MARMOT_APP_EVENT_KIND_CHAT, "done")]
    );

    // Every invalidation, revival and prune rebuilds the whole group, which
    // must project exactly as recording did.
    store
        .rebuild_message_timeline_for_group(&"11".repeat(32))
        .unwrap();
    assert_eq!(list(&store), messages);
    store
        .invalidate_app_event_by_source("source-start", "LosingBranch")
        .unwrap();
    assert_eq!(list(&store), messages);
}

#[test]
fn timeline_search_matches_literal_text_after_unicode_lowercasing() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    for (message_id, plaintext) in [
        ("percent", "50% complete"),
        ("percent-wildcard", "500 complete"),
        ("underscore", "a_b"),
        ("underscore-wildcard", "axb"),
        ("backslash", r"path\name"),
        ("backslash-absent", "pathname"),
        ("mixed-case", "Hello There"),
        ("unicode-case", "Une ÉCOLE"),
    ] {
        store
            .record_app_event(&chat(message_id, "alice", 1, plaintext))
            .unwrap();
    }

    for (search, expected_id) in [
        ("50%", "percent"),
        ("a_b", "underscore"),
        (r"path\name", "backslash"),
        ("hello", "mixed-case"),
        (" école ", "unicode-case"),
    ] {
        let page = store
            .message_timeline(TimelineMessageQuery {
                group_id_hex: Some("11".repeat(32)),
                search: Some(search.to_owned()),
                ..TimelineMessageQuery::default()
            })
            .unwrap();
        assert_eq!(
            page.messages
                .iter()
                .map(|message| message.message_id_hex.as_str())
                .collect::<Vec<_>>(),
            vec![expected_id]
        );
    }
}

#[test]
fn timeline_search_cross_groups() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let store = storage.app_storage();
    let groups = ["11".repeat(32), "22".repeat(32)];
    let count = MAX_TIMELINE_LIMIT / 2 + 3;
    cgka_traits::StorageProvider::with_transaction(&storage, |_| {
        for index in 0..count {
            for group in &groups {
                let mut event = chat(&format!("message-{index:04}"), "alice", 10, "needle");
                event.group_id_hex = group.clone();
                event.source_message_id_hex = Some(format!("source-{group}-{index:04}"));
                store.record_app_event(&event)?;
            }
        }
        Ok::<_, StorageError>(())
    })
    .unwrap();
    let expected = (0..count)
        .flat_map(|index| {
            groups
                .iter()
                .map(move |group| (format!("message-{index:04}"), group.clone()))
        })
        .collect::<Vec<_>>();
    let keys = |page: &TimelinePage| {
        page.messages
            .iter()
            .map(|row| (row.message_id_hex.clone(), row.group_id_hex.clone()))
            .collect::<Vec<_>>()
    };
    let query = |pagination, cursor_group_id| TimelineMessageQuery {
        search: Some("needle".to_owned()),
        search_wall_clock: true,
        cursor_group_id,
        pagination,
        ..Default::default()
    };
    let head = store
        .message_timeline(query(
            TimelinePagination {
                limit: Some(MAX_TIMELINE_LIMIT + 100),
                ..Default::default()
            },
            None,
        ))
        .unwrap();
    assert_eq!(head.messages.len(), MAX_TIMELINE_LIMIT);
    assert!(head.has_more_before);
    assert_eq!(keys(&head), expected[6..]);
    let cursor = &head.messages[0];
    for cursor_index in [0, 1] {
        let cursor = &head.messages[cursor_index];
        for inclusive in [false, true] {
            let before = store
                .message_timeline(query(
                    TimelinePagination {
                        before: Some(cursor.timeline_at),
                        before_message_id: Some(cursor.message_id_hex.clone()),
                        before_inclusive: inclusive,
                        limit: Some(MAX_TIMELINE_LIMIT),
                        ..Default::default()
                    },
                    Some(cursor.group_id_hex.clone()),
                ))
                .unwrap();
            assert_eq!(
                keys(&before),
                expected[..6 + cursor_index + usize::from(inclusive)]
            );
            assert!(!before.has_more_before);
            assert!(before.has_more_after);
        }
    }
    let mut after_keys = Vec::new();
    let mut pagination = TimelinePagination {
        after: Some(0),
        after_message_id: Some(String::new()),
        limit: Some(MAX_TIMELINE_LIMIT - 1),
        ..Default::default()
    };
    let mut cursor_group = String::new();
    loop {
        let page = store
            .message_timeline(query(pagination.clone(), Some(cursor_group.clone())))
            .unwrap();
        after_keys.extend(keys(&page));
        if !page.has_more_after {
            break;
        }
        let last = page.messages.last().unwrap();
        pagination.after = Some(last.timeline_at);
        pagination.after_message_id = Some(last.message_id_hex.clone());
        cursor_group = last.group_id_hex.clone();
    }
    assert_eq!(after_keys, expected);
    for pagination in [
        pagination,
        TimelinePagination {
            before: Some(10),
            before_message_id: Some(cursor.message_id_hex.clone()),
            ..Default::default()
        },
    ] {
        let missing_group = store.message_timeline(query(pagination, None));
        assert!(matches!(missing_group, Err(StorageError::Backend(message))
            if message == "timeline account-wide search cursor requires cursor_group_id"));
    }
}

#[test]
fn timeline_search_filter_bounds() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let store = storage.app_storage();
    let mut matching = chat("match", "alice", 10, "Une ÉCOLE 50% a_b");
    matching.tags = vec![vec!["imeta".into(), "m Image/PNG".into()]];
    store.record_app_event(&matching).unwrap();
    cgka_traits::StorageProvider::with_transaction(&storage, |_| {
        for index in 0..=MAX_TIMELINE_LIMIT {
            let mut newer = matching.clone();
            newer.message_id_hex = format!("newer-{index:04}");
            newer.source_message_id_hex = Some(format!("source-newer-{index:04}"));
            newer.recorded_at = 11;
            newer.received_at = 11;
            store.record_app_event(&newer)?;
        }
        for (id, sender, at, text, mime) in [
            (
                "before-since",
                "alice",
                9,
                "Une ÉCOLE 50% a_b",
                "m image/png",
            ),
            ("sender", "Alice", 10, "Une ÉCOLE 50% a_b", "m image/png"),
            ("text", "alice", 10, "Une ÉCOLE 500 axb", "m image/png"),
            (
                "attachment",
                "alice",
                10,
                "Une ÉCOLE 50% a_b",
                "m application/pdf",
            ),
        ] {
            let mut event = chat(id, sender, at, text);
            event.tags = vec![vec!["imeta".into(), mime.into()]];
            store.record_app_event(&event)?;
        }
        Ok::<_, StorageError>(())
    })
    .unwrap();
    let page = store
        .message_timeline(TimelineMessageQuery {
            search: Some(" école 50% a_b ".into()),
            sender: Some("alice".into()),
            since: Some(10),
            until: Some(11),
            attachment_type: TimelineAttachmentType::Image,
            search_wall_clock: true,
            pagination: TimelinePagination {
                limit: Some(1),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert_eq!(ids(&page), ["match"]);
    assert!(!page.has_more_before);
}

#[test]
fn timeline_search_mime_tags() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let store = storage.app_storage();
    for (id, attachments) in [
        ("audio", vec![vec!["m AuDiO/ogg"]]),
        ("file", vec![vec!["m application/pdf"]]),
        ("image", vec![vec!["m IMAGE/png"]]),
        (
            "mixed",
            vec![vec!["m image/png"], vec!["m application/pdf"]],
        ),
        ("multi-mime", vec![vec!["m application/pdf", "m image/png"]]),
        ("none", vec![]),
        ("unknown", vec![vec!["filename mystery"]]),
        ("video", vec![vec!["m ViDeO/mp4"]]),
    ] {
        let mut event = chat(id, "alice", 10, "attachment");
        event.tags = attachments
            .into_iter()
            .map(|fields| {
                std::iter::once("imeta")
                    .chain(fields)
                    .map(str::to_owned)
                    .collect()
            })
            .collect();
        store.record_app_event(&event).unwrap();
    }
    storage
        .lock()
        .unwrap()
        .execute(
            "UPDATE message_timeline SET media_json = '{not-json' WHERE message_id_hex = 'image'",
            [],
        )
        .unwrap();
    for (attachment_type, expected) in [
        (
            TimelineAttachmentType::Any,
            vec![
                "audio",
                "file",
                "image",
                "mixed",
                "multi-mime",
                "none",
                "unknown",
                "video",
            ],
        ),
        (
            TimelineAttachmentType::Image,
            vec!["image", "mixed", "multi-mime"],
        ),
        (TimelineAttachmentType::Video, vec!["video"]),
        (TimelineAttachmentType::Audio, vec!["audio"]),
        (
            TimelineAttachmentType::File,
            vec!["file", "mixed", "unknown"],
        ),
        (
            TimelineAttachmentType::Attachment,
            vec![
                "audio",
                "file",
                "image",
                "mixed",
                "multi-mime",
                "unknown",
                "video",
            ],
        ),
    ] {
        let page = store
            .message_timeline(TimelineMessageQuery {
                attachment_type,
                search_wall_clock: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(ids(&page), expected, "{attachment_type:?}");
    }
}

#[test]
fn timeline_search_corrupt_tags() {
    let storage = SqliteAccountStorage::in_memory().unwrap();
    let store = storage.app_storage();
    let mut image = chat("image", "alice", 10, "attachment");
    image.tags = vec![vec!["imeta".into(), "m image/png".into()]];
    store.record_app_event(&image).unwrap();
    for (id, tags) in [
        ("invalid", "not json"),
        ("scalar", r#""imeta""#),
        ("object", r#"{"tags":[["imeta","m image/png"]]}"#),
        ("elements", r#"["imeta",null,7,{}]"#),
    ] {
        store
            .record_app_event(&chat(id, "alice", 10, "attachment"))
            .unwrap();
        storage
            .lock()
            .unwrap()
            .execute(
                "UPDATE message_timeline SET tags_json = ?1 WHERE message_id_hex = ?2",
                params![tags, id],
            )
            .unwrap();
    }
    for (attachment_type, expected) in [
        (TimelineAttachmentType::Image, vec!["image"]),
        (TimelineAttachmentType::File, vec![]),
        (TimelineAttachmentType::Attachment, vec!["image"]),
    ] {
        let page = store
            .message_timeline(TimelineMessageQuery {
                attachment_type,
                search_wall_clock: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(ids(&page), expected, "{attachment_type:?}");
    }
}

#[test]
fn sender_own_invalidated_message_stays_as_tombstone() {
    // Issue #111: a sender's own message invalidated by convergence (losing
    // branch) must not silently disappear; it stays with a status instead.
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let mut own = chat("target", "alice", 1, "my message");
    own.direction = "sent".to_owned();
    store.record_app_event(&own).unwrap();

    let update = store
        .invalidate_app_event_by_source("source-target", "LosingBranch")
        .unwrap()
        .expect("projection update");

    assert!(
        update.changes.iter().any(|change| matches!(
            change,
            TimelineMessageChange::Upsert { message, .. }
                if message.message_id_hex == "target"
                    && message.invalidation_status.as_deref() == Some("LosingBranch")
        )),
        "invalidation should upsert a tombstone, not remove the row"
    );
    assert!(
        !update
            .changes
            .iter()
            .any(|change| matches!(change, TimelineMessageChange::Remove { .. })),
        "the sender's own message must not be removed"
    );

    let rows = list(&store);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].message_id_hex, "target");
    assert_eq!(rows[0].direction, "sent");
    assert_eq!(rows[0].invalidation_status.as_deref(), Some("LosingBranch"));
    assert_eq!(rows[0].plaintext, "my message", "content is preserved");
}

#[test]
fn message_id_invalidation_is_group_scoped() {
    // Inner app-event ids are NIP-01 hashes with no group binding, so the same
    // account sending identical content to two groups in the same second
    // produces the same message_id_hex in both. Invalidating one group's copy
    // (e.g. reason "local_publish_failed" when one fan-out leg fails) must NOT
    // touch the other group's delivered copy. Regression for mdk#156.
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let group_a = "11".repeat(32);
    let group_b = "22".repeat(32);

    // Same message_id_hex ("dup") in both groups; the table's
    // UNIQUE(group_id_hex, message_id_hex) lets both rows coexist. Distinct
    // source ids keep the partial unique source index satisfied.
    let mut event_a = chat("dup", "alice", 1, "hello");
    event_a.group_id_hex = group_a.clone();
    event_a.source_message_id_hex = Some("source-a".to_owned());
    let mut event_b = chat("dup", "alice", 1, "hello");
    event_b.group_id_hex = group_b.clone();
    event_b.source_message_id_hex = Some("source-b".to_owned());
    store.record_app_event(&event_a).unwrap();
    store.record_app_event(&event_b).unwrap();

    // Invalidate only group A's copy.
    let update = store
        .invalidate_app_event_by_message_id(&group_a, "dup", "local_publish_failed")
        .unwrap()
        .expect("projection update");
    // The returned update must be for group A.
    assert_eq!(update.group_id_hex, group_a);
    assert!(update.changes.iter().any(|change| matches!(
        change,
        TimelineMessageChange::Upsert { message, .. }
            if message.message_id_hex == "dup"
                && message.invalidation_status.as_deref() == Some("local_publish_failed")
    )));

    let rows_a = store
        .message_timeline(TimelineMessageQuery {
            group_id_hex: Some(group_a.clone()),
            ..TimelineMessageQuery::default()
        })
        .unwrap()
        .messages;
    assert_eq!(rows_a.len(), 1);
    assert_eq!(
        rows_a[0].invalidation_status.as_deref(),
        Some("local_publish_failed"),
        "group A's copy should be invalidated"
    );

    // Group B's copy must remain untouched (delivered, not a tombstone).
    let rows_b = store
        .message_timeline(TimelineMessageQuery {
            group_id_hex: Some(group_b.clone()),
            ..TimelineMessageQuery::default()
        })
        .unwrap()
        .messages;
    assert_eq!(rows_b.len(), 1);
    assert_eq!(
        rows_b[0].invalidation_status, None,
        "group B's copy must NOT be invalidated by group A's failure"
    );
}

#[test]
fn parent_invalidation_keeps_parent_as_tombstone_and_reply_preview() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&chat("parent", "alice", 1, "the original"))
        .unwrap();
    store
        .record_app_event(&reply("reply", "bob", "parent", 2, "answer"))
        .unwrap();

    let update = store
        .invalidate_app_event_by_source("source-parent", "LosingBranch")
        .unwrap()
        .expect("projection update");

    // The parent is kept as a tombstone (content preserved), not removed.
    assert!(update.changes.iter().any(|change| matches!(
        change,
        TimelineMessageChange::Upsert { message, .. }
            if message.message_id_hex == "parent"
                && message.invalidation_status.as_deref() == Some("LosingBranch")
    )));
    assert!(
        !update
            .changes
            .iter()
            .any(|change| matches!(change, TimelineMessageChange::Remove { .. }))
    );

    let rows = list(&store);
    let parent = rows
        .iter()
        .find(|m| m.message_id_hex == "parent")
        .expect("parent kept as tombstone");
    assert_eq!(parent.invalidation_status.as_deref(), Some("LosingBranch"));
    assert_eq!(parent.plaintext, "the original");
    // The reply still resolves its preview against the retained parent.
    let reply = rows
        .iter()
        .find(|m| m.message_id_hex == "reply")
        .expect("reply kept");
    let preview = reply.reply_preview.as_ref().expect("reply preview");
    assert_eq!(preview.invalidation_status.as_deref(), Some("LosingBranch"));
    assert_eq!(preview.plaintext, "the original");
}

#[test]
fn reaction_source_invalidation_returns_changed_target_projection() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&chat("target", "alice", 1, "hello"))
        .unwrap();
    store
        .record_app_event(&reaction("reaction-1", "bob", "target", 2, "+"))
        .unwrap();

    let update = store
        .invalidate_app_event_by_source("source-reaction-1", "losing_branch")
        .unwrap()
        .expect("projection update");

    assert_eq!(update.messages.len(), 1);
    assert_eq!(update.messages[0].message_id_hex, "target");
    assert!(update.changes.iter().any(|change| {
        matches!(
            change,
            TimelineMessageChange::Upsert {
                trigger: TimelineUpdateTrigger::ReactionRemoved,
                message,
            } if message.message_id_hex == "target"
        )
    }));
    assert!(
        update.messages[0]
            .reactions
            .by_emoji
            .get("+")
            .is_none_or(Vec::is_empty)
    );
    assert!(update.messages[0].reactions.user_reactions.is_empty());
}

#[test]
fn invalidating_a_reaction_retraction_restores_the_reaction() {
    // A rewind that withdraws the delete which retracted a reaction brings the
    // reaction back, and live screens learn it as a reaction added.
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&chat("target", "alice", 1, "hello"))
        .unwrap();
    store
        .record_app_event(&reaction("reaction-1", "bob", "target", 2, "+"))
        .unwrap();
    store
        .record_app_event(&delete("retract", "bob", "reaction-1", 3))
        .unwrap();
    assert!(list(&store)[0].reactions.by_emoji.is_empty());

    let update = store
        .invalidate_app_event_by_source("source-retract", "LosingBranch")
        .unwrap()
        .expect("projection update");

    assert!(matches!(
        update.changes.as_slice(),
        [TimelineMessageChange::Upsert {
            trigger: TimelineUpdateTrigger::ReactionAdded,
            message,
        }] if message.message_id_hex == "target"
            && message.reactions.by_emoji.get("+").map(Vec::as_slice)
                == Some(["bob".to_owned()].as_slice())
    ));
}

#[test]
fn orphan_reaction_invalidation_does_not_remove_missing_target() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&reaction("reaction-1", "bob", "target", 1, "+"))
        .unwrap();

    let update = store
        .invalidate_app_event_by_source("source-reaction-1", "losing_branch")
        .unwrap()
        .expect("projection update");

    assert!(update.messages.is_empty());
    assert!(update.changes.is_empty());
}

#[test]
fn no_op_delete_invalidation_does_not_emit_unchanged_target() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&chat("target", "alice", 1, "hello"))
        .unwrap();
    store
        .record_app_event(&delete("delete-1", "bob", "target", 2))
        .unwrap();

    let update = store
        .invalidate_app_event_by_source("source-delete-1", "losing_branch")
        .unwrap()
        .expect("projection update");

    assert!(update.changes.is_empty());
}

#[test]
fn timeline_message_target_resolves_single_row_and_reflects_state() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&chat("target", "alice", 1, "hello"))
        .unwrap();

    // A present, delivered row returns its sender/plaintext/kind and is neither
    // deleted nor invalidated.
    let found = store
        .timeline_message_target(&"11".repeat(32), "target")
        .unwrap()
        .expect("target row");
    assert_eq!(found.sender, "alice");
    assert_eq!(found.plaintext, "hello");
    assert_eq!(found.kind, MARMOT_APP_EVENT_KIND_CHAT);
    assert!(!found.deleted);
    assert!(!found.invalidated);

    let full = store
        .timeline_message(&"11".repeat(32), "target")
        .unwrap()
        .expect("complete target row");
    assert_eq!(full.message_id_hex, "target");
    assert_eq!(full.sender, "alice");
    assert_eq!(full.plaintext, "hello");
    assert_eq!(full.timeline_at, 1);

    // Absent id in the same group → None.
    assert!(
        store
            .timeline_message_target(&"11".repeat(32), "missing")
            .unwrap()
            .is_none()
    );

    // Scoped to the group: the same id in another group is not visible.
    assert!(
        store
            .timeline_message_target(&"22".repeat(32), "target")
            .unwrap()
            .is_none()
    );

    // The author deletes their own message: the row is kept, marked deleted,
    // with its plaintext cleared, so there is nothing to leak.
    store
        .record_app_event(&chat("deleted", "alice", 2, "secret body"))
        .unwrap();
    store
        .record_app_event(&delete("delete-1", "alice", "deleted", 3))
        .unwrap();
    let found = store
        .timeline_message_target(&"11".repeat(32), "deleted")
        .unwrap()
        .expect("deleted target row still present");
    assert!(found.deleted);
    assert!(!found.invalidated);
    assert_eq!(found.plaintext, "");

    store
        .record_app_event(&chat("invalidated", "alice", 4, "hello"))
        .unwrap();
    store
        .invalidate_app_event_by_source("source-invalidated", "LosingBranch")
        .unwrap()
        .expect("projection update");
    let found = store
        .timeline_message_target(&"11".repeat(32), "invalidated")
        .unwrap()
        .expect("invalidated target row still present");
    assert!(found.invalidated);
    assert!(!found.deleted);
}

fn modifier_edge_count(store: &SqliteAccountStorage, modifier_message_id_hex: &str) -> i64 {
    let conn = store.lock().unwrap();
    conn.query_row(
        "SELECT COUNT(*) FROM message_modifier_edges
         WHERE group_id_hex = ?1 AND modifier_message_id_hex = ?2",
        params![&"11".repeat(32), modifier_message_id_hex],
        |row| row.get(0),
    )
    .unwrap()
}

#[test]
fn reaction_appears_in_summary_via_indexed_edge() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&chat("target", "alice", 1, "hello"))
        .unwrap();
    store
        .record_app_event(&reaction("reaction-1", "bob", "target", 2, "+"))
        .unwrap();

    let message = list(&store).pop().unwrap();

    assert_eq!(message.reactions.user_reactions.len(), 1);
    assert_eq!(
        message.reactions.user_reactions[0].reaction_message_id_hex,
        "reaction-1"
    );
    assert_eq!(message.reactions.user_reactions[0].emoji, "+");
    assert_eq!(
        message.reactions.by_emoji.get("+").map(Vec::as_slice),
        Some(["bob".to_owned()].as_slice())
    );
}

#[test]
fn reaction_deleted_by_its_sender_is_excluded_but_other_sender_does_not_retract() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&chat("target", "alice", 1, "hello"))
        .unwrap();
    store
        .record_app_event(&reaction("reaction-1", "bob", "target", 2, "+"))
        .unwrap();

    // A delete from a DIFFERENT sender than the reaction author must not retract
    // the reaction.
    store
        .record_app_event(&delete("mallory-retract", "mallory", "reaction-1", 3))
        .unwrap();
    let message = list(&store).pop().unwrap();
    assert_eq!(
        message.reactions.user_reactions.len(),
        1,
        "a delete by a different sender must not retract the reaction"
    );
    // Every invalidation and rewind rebuilds the group, which applies the
    // same author rule.
    store
        .rebuild_message_timeline_for_group(&"11".repeat(32))
        .unwrap();
    assert_eq!(
        list(&store).pop().unwrap().reactions.user_reactions.len(),
        1,
        "a rebuild must not let a different sender retract the reaction"
    );

    // The reaction author's own delete retracts it.
    let update = store
        .record_app_event(&delete("bob-retract", "bob", "reaction-1", 4))
        .unwrap();
    assert!(update.changes.iter().any(|change| matches!(
        change,
        TimelineMessageChange::Upsert {
            trigger: TimelineUpdateTrigger::ReactionRemoved,
            message,
        } if message.message_id_hex == "target"
    )));
    let message = list(&store).pop().unwrap();
    assert!(
        message.reactions.user_reactions.is_empty(),
        "a delete by the reaction author retracts the reaction"
    );
    assert!(message.reactions.by_emoji.is_empty());
}

#[test]
fn message_delete_by_sender_clears_content_and_reactions_but_other_sender_does_not() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&chat("target", "alice", 1, "secret"))
        .unwrap();
    store
        .record_app_event(&reaction("reaction-1", "bob", "target", 2, "+"))
        .unwrap();

    // A delete from someone other than the message author leaves it intact.
    store
        .record_app_event(&delete("mallory-delete", "mallory", "target", 3))
        .unwrap();
    let message = list(&store).pop().unwrap();
    assert!(!message.deleted);
    assert_eq!(message.plaintext, "secret");
    assert_eq!(message.reactions.user_reactions.len(), 1);

    // The message author's own delete clears content and reactions.
    store
        .record_app_event(&delete("alice-delete", "alice", "target", 4))
        .unwrap();
    let message = list(&store).pop().unwrap();
    assert!(message.deleted);
    assert_eq!(
        message.deleted_by_message_id_hex.as_deref(),
        Some("alice-delete")
    );
    assert_eq!(message.plaintext, "");
    assert!(message.reactions.user_reactions.is_empty());
    assert!(message.reactions.by_emoji.is_empty());
}

#[test]
fn moderation_grant_delete_tombstones_other_members_message() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&chat("target", "alice", 1, "secret"))
        .unwrap();
    store
        .record_app_event(&reaction("reaction-1", "bob", "target", 2, "+"))
        .unwrap();
    store
        .record_app_event(&moderated_delete("admin-delete", "carol", "target", 3))
        .unwrap();

    let message = list(&store).pop().unwrap();

    assert!(message.deleted);
    assert_eq!(
        message.deleted_by_message_id_hex.as_deref(),
        Some("admin-delete")
    );
    assert_eq!(message.plaintext, "");
    assert!(message.reactions.user_reactions.is_empty());
    assert!(message.reactions.by_emoji.is_empty());
}

#[test]
fn moderation_grant_delete_tombstones_target_arriving_later() {
    // Out-of-order delivery: the moderation delete lands before its target.
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&moderated_delete("admin-delete", "carol", "target", 1))
        .unwrap();
    store
        .record_app_event(&chat("target", "alice", 2, "secret"))
        .unwrap();

    let message = list(&store).pop().unwrap();

    assert!(message.deleted);
    assert_eq!(message.plaintext, "");
}

#[test]
fn moderation_grant_survives_full_timeline_rebuild() {
    // The grant is persisted with the delete event, so rebuilding the
    // projection from raw app events must keep honoring the moderated
    // tombstone even though the admin set is long gone from this layer.
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&chat("target", "alice", 1, "secret"))
        .unwrap();
    store
        .record_app_event(&moderated_delete("admin-delete", "carol", "target", 2))
        .unwrap();

    store
        .rebuild_message_timeline_for_group(&"11".repeat(32))
        .unwrap();

    let message = list(&store).pop().unwrap();
    assert!(message.deleted);
    assert_eq!(
        message.deleted_by_message_id_hex.as_deref(),
        Some("admin-delete")
    );
    assert_eq!(message.plaintext, "");
}

#[test]
fn moderation_grant_does_not_retract_other_members_reaction() {
    // Reaction retraction keeps its sender-equality forged-delete guard;
    // moderation authority applies to messages, not to reaction removal.
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&chat("target", "alice", 1, "hello"))
        .unwrap();
    store
        .record_app_event(&reaction("reaction-1", "bob", "target", 2, "+"))
        .unwrap();
    store
        .record_app_event(&moderated_delete("admin-delete", "carol", "reaction-1", 3))
        .unwrap();

    let message = list(&store).pop().unwrap();

    assert!(!message.deleted);
    assert_eq!(message.reactions.user_reactions.len(), 1);
}

#[test]
fn re_recording_a_delete_freezes_the_stored_moderation_grant() {
    // The default path must keep an honored grant: a re-received / echoed
    // delete recomputed as non-moderated after an admin-set change cannot
    // resurrect the tombstoned message.
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&chat("target", "alice", 1, "secret"))
        .unwrap();
    store
        .record_app_event(&moderated_delete("admin-delete", "carol", "target", 2))
        .unwrap();
    // Echo of the same delete id, now without a grant.
    store
        .record_app_event(&delete("admin-delete", "carol", "target", 2))
        .unwrap();

    let message = list(&store).pop().unwrap();
    assert!(message.deleted, "frozen grant must keep the tombstone");
}

#[test]
fn pruning_modifier_event_cascades_its_edges() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    app.record_app_event(&chat("target", "alice", 100, "hello"))
        .unwrap();
    app.record_app_event(&reaction("reaction-old", "bob", "target", 10, "+"))
        .unwrap();
    assert_eq!(modifier_edge_count(&store, "reaction-old"), 1);

    app.prune_app_events_before(&"11".repeat(32), 50, "local", &no_mentions)
        .unwrap();

    assert_eq!(
        modifier_edge_count(&store, "reaction-old"),
        0,
        "pruning the modifier app_event must cascade-delete its modifier edges"
    );
}

#[test]
fn many_reactions_retract_across_bind_parameter_chunk_boundary() {
    // Exercises the chunked deleted-reaction lookup: a single hot message with
    // more reactions than SQLITE_BIND_PARAMETER_CHUNK forces the retract query
    // to span multiple chunks. Every reaction author but the last has already
    // deleted their reaction when it arrives, so exactly one survives only if
    // every chunk of the lookup is read. Recording the deletes first keeps the
    // target's reprojections to one per reaction.
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&chat("target", "alice", 1, "hello"))
        .unwrap();

    let count = SQLITE_BIND_PARAMETER_CHUNK + 50;
    for i in 0..count - 1 {
        store
            .record_app_event(&delete(
                &format!("delete-{i}"),
                &format!("sender-{i}"),
                &format!("reaction-{i}"),
                3,
            ))
            .unwrap();
    }
    for i in 0..count {
        store
            .record_app_event(&reaction(
                &format!("reaction-{i}"),
                &format!("sender-{i}"),
                "target",
                2,
                "+",
            ))
            .unwrap();
    }

    let message = list(&store).pop().unwrap();
    let survivor = format!("sender-{}", count - 1);
    assert_eq!(
        message
            .reactions
            .user_reactions
            .iter()
            .map(|reaction| reaction.sender.as_str())
            .collect::<Vec<_>>(),
        [survivor.as_str()],
        "every retracted reaction stays retracted whichever chunk its id lands in"
    );
    assert_eq!(
        message.reactions.by_emoji.get("+").map(Vec::as_slice),
        Some([survivor].as_slice())
    );
}

/// A locally accepted send whose intent the engine retained: the row exists
/// optimistically but has never been published, so `source_message_id_hex` is
/// still NULL and the derived delivery state is `pending`.
fn pending_sent(group_id_hex: &str, id: &str, at: u64) -> StoredAppEvent {
    StoredAppEvent {
        group_id_hex: group_id_hex.to_owned(),
        message_id_hex: id.to_owned(),
        source_message_id_hex: None,
        source_epoch: None,
        direction: "sent".to_owned(),
        sender: "self".to_owned(),
        plaintext: "held".to_owned(),
        kind: MARMOT_APP_EVENT_KIND_CHAT,
        tags: Vec::new(),
        recorded_at: at,
        received_at: at,
        origin_commit_id: None,
        moderation_grant: false,
    }
}

/// A send the relay already accepted: same direction as [`pending_sent`], but
/// it carries its transport source id, so its delivery state is `delivered`.
fn published_sent(group_id_hex: &str, id: &str, at: u64) -> StoredAppEvent {
    StoredAppEvent {
        source_message_id_hex: Some(format!("source-{id}")),
        source_epoch: Some(1),
        ..pending_sent(group_id_hex, id, at)
    }
}

#[test]
fn sweeping_a_terminal_group_invalidates_only_its_own_unpublished_sends() {
    // Disband and local removal purge the whole outbound queue, so every one of
    // the group's accepted-but-unpublished sends is dead at once. The sweep must
    // reach exactly those rows: not the group's delivered sends, not received
    // rows, and not another group's held sends.
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let dead_group = "11".repeat(32);
    let live_group = "22".repeat(32);
    store
        .record_app_event(&pending_sent(&dead_group, "held-a", 10))
        .unwrap();
    store
        .record_app_event(&pending_sent(&dead_group, "held-b", 11))
        .unwrap();
    store
        .record_app_event(&published_sent(&dead_group, "delivered", 12))
        .unwrap();
    store
        .record_app_event(&chat("received", "peer", 13, "from a peer"))
        .unwrap();
    store
        .record_app_event(&pending_sent(&live_group, "other-group-held", 14))
        .unwrap();
    // Two held reactions on one received row: one live update for it, not two.
    for (id, emoji) in [("held-like", "+"), ("held-wave", "wave")] {
        store
            .record_app_event(&StoredAppEvent {
                source_message_id_hex: None,
                direction: "sent".to_owned(),
                ..reaction(id, "self", "received", 15, emoji)
            })
            .unwrap();
    }
    let reactions_on_received = |store: &SqliteAppStorage| {
        list(store)
            .into_iter()
            .find(|row| row.message_id_hex == "received")
            .map(|row| row.reactions.user_reactions.len())
    };
    assert_eq!(reactions_on_received(&store), Some(2));

    let update = store
        .invalidate_pending_sent_app_events_for_group(&dead_group, "local_publish_failed")
        .unwrap()
        .expect("held rows should produce an update");
    assert_eq!(update.group_id_hex, dead_group);
    // Live screens learn of every swept send, once per affected row.
    let mut changed = BTreeMap::<&str, usize>::new();
    for change in &update.changes {
        let TimelineMessageChange::Upsert { message, .. } = change else {
            panic!("the sweep keeps tombstones, it never removes a row");
        };
        *changed.entry(message.message_id_hex.as_str()).or_default() += 1;
        match message.message_id_hex.as_str() {
            "held-a" | "held-b" => assert_eq!(
                message.invalidation_status.as_deref(),
                Some("local_publish_failed")
            ),
            "received" => assert!(message.reactions.user_reactions.is_empty()),
            other => panic!("the sweep reported an unaffected row: {other}"),
        }
    }
    assert_eq!(
        changed,
        BTreeMap::from([("held-a", 1), ("held-b", 1), ("received", 1)])
    );
    assert_eq!(reactions_on_received(&store), Some(0));

    let status = |group_id_hex: &str, id: &str| {
        store
            .message_timeline(TimelineMessageQuery {
                group_id_hex: Some(group_id_hex.to_owned()),
                ..TimelineMessageQuery::default()
            })
            .unwrap()
            .messages
            .into_iter()
            .find(|row| row.message_id_hex == id)
            .map(|row| row.invalidation_status)
    };
    assert_eq!(
        status(&dead_group, "held-a"),
        Some(Some("local_publish_failed".to_owned()))
    );
    assert_eq!(
        status(&dead_group, "held-b"),
        Some(Some("local_publish_failed".to_owned()))
    );
    assert_eq!(status(&dead_group, "delivered"), Some(None));
    assert_eq!(status(&dead_group, "received"), Some(None));
    assert_eq!(status(&live_group, "other-group-held"), Some(None));
}

#[test]
fn sweeping_a_group_with_no_unpublished_sends_reports_nothing() {
    // A group that disbands with an empty outbound queue — the common case —
    // must not manufacture a projection update for subscribers to react to.
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let group_id_hex = "11".repeat(32);
    store
        .record_app_event(&published_sent(&group_id_hex, "delivered", 10))
        .unwrap();

    assert!(
        store
            .invalidate_pending_sent_app_events_for_group(&group_id_hex, "local_publish_failed")
            .unwrap()
            .is_none()
    );
}

#[test]
fn sweeping_a_group_twice_leaves_the_first_outcome_intact() {
    // The sweep runs from the sync ingest loop, whose error path retries the
    // whole batch. A second pass over already-swept rows must be inert: no
    // rewritten reason, and no redundant update for live subscribers. A later
    // sweep that does find a new held row must still leave the first outcome.
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let group_id_hex = "11".repeat(32);
    store
        .record_app_event(&pending_sent(&group_id_hex, "held", 10))
        .unwrap();

    assert!(
        store
            .invalidate_pending_sent_app_events_for_group(&group_id_hex, "local_publish_failed")
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .invalidate_pending_sent_app_events_for_group(&group_id_hex, "something_else")
            .unwrap()
            .is_none()
    );
    store
        .record_app_event(&pending_sent(&group_id_hex, "held-later", 11))
        .unwrap();
    assert!(
        store
            .invalidate_pending_sent_app_events_for_group(&group_id_hex, "something_else")
            .unwrap()
            .is_some()
    );
    let status = |id: &str| {
        list(&store)
            .into_iter()
            .find(|row| row.message_id_hex == id)
            .map(|row| row.invalidation_status)
    };
    assert_eq!(
        status("held"),
        Some(Some("local_publish_failed".to_owned()))
    );
    assert_eq!(
        status("held-later"),
        Some(Some("something_else".to_owned()))
    );
}

#[test]
fn publishing_a_held_send_reports_a_delivery_state_change_not_a_new_message() {
    // The pending -> delivered flip is the whole point of the delivery badge,
    // but it reached subscribers indistinguishable from a brand-new message, so
    // a client could not update the badge without re-reading the row.
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let group_id_hex = "11".repeat(32);
    store
        .record_app_event(&pending_sent(&group_id_hex, "held", 10))
        .unwrap();

    let finalized = store
        .finalize_app_event_source_retention(
            &group_id_hex,
            "held",
            Some("source-held"),
            9,
            AppMessageRetentionDecision::new(10, 300),
        )
        .unwrap()
        .expect("finalization update");
    let trigger = finalized
        .changes
        .iter()
        .find_map(|change| match change {
            TimelineMessageChange::Upsert { trigger, message }
                if message.message_id_hex == "held" =>
            {
                Some(trigger.clone())
            }
            _ => None,
        })
        .expect("the finalized row must be reported as changed");
    assert_eq!(trigger, TimelineUpdateTrigger::DeliveryOrSendStateChanged);
}

#[test]
fn finalizing_an_already_published_send_is_not_a_delivery_state_change() {
    // A row that already carried a source id was already `delivered`; a later
    // retention finalization changes no delivery state and must keep reporting
    // whatever its content warranted.
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let group_id_hex = "11".repeat(32);
    store
        .record_app_event(&chat("published", "alice", 10, "already delivered"))
        .unwrap();

    let finalized = store
        .finalize_app_event_source_retention(
            &group_id_hex,
            "published",
            Some("source-published"),
            9,
            AppMessageRetentionDecision::new(10, 300),
        )
        .unwrap()
        .expect("finalization update");
    let trigger = finalized
        .changes
        .iter()
        .find_map(|change| match change {
            TimelineMessageChange::Upsert { trigger, message }
                if message.message_id_hex == "published" =>
            {
                Some(trigger.clone())
            }
            _ => None,
        })
        .expect("the finalized row must be reported as changed");
    assert_eq!(trigger, TimelineUpdateTrigger::NewMessage);
}

#[test]
fn clearing_a_local_publish_failure_revives_the_send() {
    // A send that failed to publish is retracted as `local_publish_failed`. A
    // same-second resend mints the *same* NIP-01 id, so the send path re-enters
    // the row it just tombstoned. The upsert deliberately will not revive it —
    // invalidation is terminal there — so the send intent clears the failure
    // explicitly, and the row goes back to a live pending send.
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let group_id_hex = "11".repeat(32);
    let event = pending_sent(&group_id_hex, "resent", 10);
    store.record_app_event(&event).unwrap();
    store
        .invalidate_app_event_by_message_id(&group_id_hex, "resent", "local_publish_failed")
        .unwrap()
        .expect("retract");

    let update = store
        .clear_local_publish_failure(&group_id_hex, "resent")
        .unwrap()
        .expect("clearing a retracted send must project an update");

    assert_eq!(
        update
            .messages
            .iter()
            .find(|message| message.message_id_hex == "resent")
            .map(|message| message.invalidation_status.clone()),
        Some(None),
        "the revived send must project live"
    );
    assert!(
        update.changes.iter().any(|change| matches!(
            change,
            TimelineMessageChange::Upsert {
                trigger: TimelineUpdateTrigger::DeliveryOrSendStateChanged,
                message,
            } if message.message_id_hex == "resent"
        )),
        "reviving a retracted send is a delivery-state change, not new content"
    );
    let rows = list_for_group(&store, &group_id_hex);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].invalidation_status, None);
}

#[test]
fn clearing_a_local_publish_failure_refuses_every_row_it_does_not_own() {
    // Mutation strength: each arm below pins one conjunct of the WHERE clause.
    // Widening the predicate — dropping the direction guard, the reason guard,
    // or the invalidated guard — revives a row that no send intent owns. The
    // reason literal is shared with the #1604 terminal-group sweep, so the
    // direction and reason guards are not interchangeable.
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let group_id_hex = "11".repeat(32);

    // A *received* row carrying the same reason: only a local send can be
    // retried, so direction alone must disqualify it.
    let mut received = chat("received-row", "bob", 10, "peer text");
    received.group_id_hex = group_id_hex.clone();
    store.record_app_event(&received).unwrap();
    store
        .invalidate_app_event_by_message_id(&group_id_hex, "received-row", "local_publish_failed")
        .unwrap()
        .expect("retract");

    // A sent row withdrawn by convergence, not by a publish failure.
    let losing = pending_sent(&group_id_hex, "losing-send", 11);
    store.record_app_event(&losing).unwrap();
    store
        .invalidate_app_event_by_message_id(&group_id_hex, "losing-send", "LosingBranch")
        .unwrap()
        .expect("retract");

    // A live sent row: nothing to clear.
    let live = pending_sent(&group_id_hex, "live-send", 12);
    store.record_app_event(&live).unwrap();

    for message_id_hex in ["received-row", "losing-send", "live-send", "absent"] {
        assert!(
            store
                .clear_local_publish_failure(&group_id_hex, message_id_hex)
                .unwrap()
                .is_none(),
            "{message_id_hex} is not a retracted local send and must not be cleared"
        );
    }

    let statuses = list_for_group(&store, &group_id_hex)
        .into_iter()
        .map(|row| (row.message_id_hex, row.invalidation_status))
        .collect::<Vec<_>>();
    assert!(statuses.contains(&(
        "received-row".to_owned(),
        Some("local_publish_failed".to_owned())
    )));
    assert!(statuses.contains(&("losing-send".to_owned(), Some("LosingBranch".to_owned()))));
    assert!(statuses.contains(&("live-send".to_owned(), None)));
}

#[test]
fn clearing_a_local_publish_failure_is_group_scoped() {
    // Inner app-event ids carry no group binding, so the same account sending
    // identical content to two groups in the same second produces one id in
    // both. Clearing one group's retracted send must not revive the other's.
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let first = "11".repeat(32);
    let second = "22".repeat(32);
    for group_id_hex in [&first, &second] {
        store
            .record_app_event(&pending_sent(group_id_hex, "shared-id", 10))
            .unwrap();
        store
            .invalidate_app_event_by_message_id(group_id_hex, "shared-id", "local_publish_failed")
            .unwrap()
            .expect("retract");
    }

    store
        .clear_local_publish_failure(&first, "shared-id")
        .unwrap()
        .expect("the addressed group's send clears");

    assert_eq!(list_for_group(&store, &first)[0].invalidation_status, None);
    assert_eq!(
        list_for_group(&store, &second)[0].invalidation_status,
        Some("local_publish_failed".to_owned()),
        "the unrelated group's copy must stay retracted"
    );
    // The assertion above reads the materialized projection, which the first
    // call only rebuilds for the group it addressed — so an unscoped UPDATE
    // would leave it stale and still passing. Ask the primitive itself: the
    // second group's row must still be there to clear.
    assert!(
        store
            .clear_local_publish_failure(&second, "shared-id")
            .unwrap()
            .is_some(),
        "the unrelated group's row must still be retracted in app_events, not just in its projection"
    );
}

#[test]
fn rerecording_a_tombstone_under_a_new_kind_keeps_it_tombstoned() {
    // A re-record may change kind and tags, which repoints the modifier edges
    // and reprojects a different target set. None of that is evidence the
    // withdrawn row came back, and the reaction must not re-apply to its target.
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    store
        .record_app_event(&chat("target", "alice", 1, "hello"))
        .unwrap();
    store
        .record_app_event(&reaction("modifier", "bob", "target", 2, "\u{1f44d}"))
        .unwrap();
    store
        .invalidate_app_event_by_message_id(&"11".repeat(32), "modifier", "LosingBranch")
        .unwrap()
        .expect("retract");

    // Same id, now a chat: kind and tags both change on conflict.
    store
        .record_app_event(&chat("modifier", "bob", 2, "no longer a reaction"))
        .unwrap();

    let rows = list(&store);
    let modifier = rows
        .iter()
        .find(|row| row.message_id_hex == "modifier")
        .expect("the tombstone still projects as its own row now that it is a chat");
    assert_eq!(
        modifier.invalidation_status.as_deref(),
        Some("LosingBranch"),
        "changing kind/tags is not evidence the withdrawn row came back"
    );
    let target = rows
        .iter()
        .find(|row| row.message_id_hex == "target")
        .expect("target");
    assert!(
        target.reactions.user_reactions.is_empty(),
        "a tombstoned modifier must never re-apply to its target"
    );
}

#[test]
fn rerecording_with_retention_keeps_the_tombstone() {
    // Production records retention, and sometimes source authority, through
    // `record_app_event_with_source`; it shares `record_app_event_inner` and
    // owes the same terminality, authority stamp included.
    for authority in [
        None,
        Some(cgka_traits::app_event::AppMessageAuthority {
            source_context: [7; 32],
            moderation_grant: false,
        }),
    ] {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let event = chat("retained", "alice", 10, "hello");
        store.record_app_event(&event).unwrap();
        store
            .invalidate_app_event_by_source("source-retained", "BeyondAppRetention")
            .unwrap()
            .expect("retract");

        store
            .record_app_event_with_source(
                &event,
                Some(AppMessageRetentionDecision::new(event.recorded_at, 300)),
                authority,
            )
            .unwrap();

        let rows = list(&store);
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].invalidation_status.as_deref(),
            Some("BeyondAppRetention")
        );
    }
}

#[test]
fn user_blocks_filter_before_pagination_and_restore_without_erasing_history() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    for (id, author, at) in [
        ("a", "alice", 1),
        ("b", "bob", 2),
        ("c", "bob", 3),
        ("d", "alice", 4),
    ] {
        store
            .record_app_event(&chat(id, author, at, "retained"))
            .unwrap();
    }
    let mut reply = chat("reply", "carol", 5, "reply");
    reply.tags = vec![vec!["e".into(), "b".into(), "".into(), "reply".into()]];
    store.record_app_event(&reply).unwrap();
    store
        .record_app_event(&reaction("react", "bob", "a", 6, "+"))
        .unwrap();
    let list = crate::StoredBlockList {
        event_id: "block".into(),
        event_created_at: 10,
        ..Default::default()
    };
    store
        .adopt_block_list(&list, &[("bob".into(), true)], 10, "local", &no_mentions)
        .unwrap();
    let page = store
        .message_timeline(TimelineMessageQuery {
            pagination: TimelinePagination {
                limit: Some(3),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert_eq!(ids(&page), ["a", "d", "reply"]);
    assert!(!page.has_more_before);
    assert!(page.messages[0].reactions.by_emoji.is_empty());
    assert!(page.messages[2].reply_preview.is_none());
    assert!(
        store
            .timeline_message(&reply.group_id_hex, "b")
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .app_messages(crate::StoredAppMessageQuery::default())
            .unwrap()
            .len(),
        6
    );
    store
        .record_app_event(&chat("during", "bob", 7, "hidden notification"))
        .unwrap();
    assert!(
        store
            .blocked_notification_suppressed(&reply.group_id_hex, "during")
            .unwrap()
    );
    store
        .adopt_block_list(
            &crate::StoredBlockList {
                event_id: "unblock".into(),
                event_created_at: 11,
                ..Default::default()
            },
            &[],
            11,
            "local",
            &no_mentions,
        )
        .unwrap();
    assert!(
        store
            .timeline_message(&reply.group_id_hex, "b")
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .blocked_notification_suppressed(&reply.group_id_hex, "during")
            .unwrap()
    );
    assert_eq!(
        store
            .message_timeline(TimelineMessageQuery::default())
            .unwrap()
            .messages
            .len(),
        6
    );
}

#[test]
fn user_blocks_notification_suppression_pruned_with_event_but_welcome_replay_fence_retained() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    app.adopt_block_list(
        &crate::StoredBlockList {
            event_id: "block".into(),
            event_created_at: 1,
            ..Default::default()
        },
        &[("bob".into(), true)],
        1,
        "local",
        &no_mentions,
    )
    .unwrap();
    let event = chat("hidden", "bob", 2, "retained until prune");
    app.record_app_event(&event).unwrap();
    app.dismiss_blocked_welcome("old-welcome").unwrap();
    assert!(
        app.blocked_notification_suppressed(&event.group_id_hex, "hidden")
            .unwrap()
    );
    store
        .lock()
        .unwrap()
        .execute(
            "DELETE FROM app_events WHERE group_id_hex=?1 AND message_id_hex=?2",
            rusqlite::params![event.group_id_hex, "hidden"],
        )
        .unwrap();
    assert!(
        !app.blocked_notification_suppressed(&event.group_id_hex, "hidden")
            .unwrap()
    );
    assert!(app.is_blocked_welcome_dismissed("old-welcome").unwrap());
}

#[test]
fn accepted_edits_resolve_authorship_order_and_reply_without_activity() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let group = "11".repeat(32);
    // Edits may precede the target. Timestamp then lexicographic id breaks ties,
    // independently of arrival order. Only one e tag and the target's author qualify.
    for event in [
        edit("z", "alice", "target", 3, "winner"),
        edit("a", "alice", "target", 3, "older tie"),
        edit("forged", "bob", "target", 9, "forged"),
    ] {
        store.record_app_event(&event).unwrap();
    }
    let mut malformed = edit("multi", "alice", "target", 10, "invalid");
    malformed.tags.push(vec!["e".into(), "unrelated".into()]);
    store.record_app_event(&malformed).unwrap();
    let original = chat("target", "alice", 1, "original");
    store.record_app_event(&original).unwrap();
    let mut reply = chat("reply", "bob", 2, "reply");
    reply
        .tags
        .push(vec!["e".into(), "target".into(), "".into(), "reply".into()]);
    store.record_app_event(&reply).unwrap();
    let target = store.timeline_message(&group, "target").unwrap().unwrap();
    assert_eq!(target.plaintext, "winner");
    assert_eq!(target.timeline_at, original.recorded_at);
    assert_eq!(target.source_message_id_hex, original.source_message_id_hex);
    assert_eq!(target.edit.as_ref().unwrap().edit_count, 2);
    assert_eq!(
        target.edit.as_ref().unwrap().latest_edit_message_id_hex,
        "z"
    );
    assert_eq!(
        list(&store).len(),
        2,
        "edits must not become transcript rows"
    );
    let update = store
        .record_app_event(&edit("new", "alice", "target", 12, "new body"))
        .unwrap();
    assert!(update.messages.iter().any(|m| m.message_id_hex == "reply"
        && m.reply_preview.as_ref().unwrap().plaintext == "new body"));
    let before = list(&store);
    store.rebuild_message_timeline_for_group(&group).unwrap();
    assert_eq!(list(&store), before, "repair must use the same resolver");
    store
        .invalidate_app_event_by_message_id(&group, "new", "LosingBranch")
        .unwrap();
    assert_eq!(
        store
            .timeline_message(&group, "target")
            .unwrap()
            .unwrap()
            .plaintext,
        "winner"
    );
}

#[test]
fn accepted_edit_history_is_paged_and_retraction_and_target_deletion_are_safe() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let group = "11".repeat(32);
    store
        .record_app_event(&chat("target", "alice", 1, "original"))
        .unwrap();
    for i in 0..5 {
        store
            .record_app_event(&edit(
                &format!("edit-{i}"),
                "alice",
                "target",
                2 + i,
                &format!("body {i}"),
            ))
            .unwrap();
    }
    let page = store
        .message_edit_history(&group, "target", None, 2)
        .unwrap();
    assert!(page.has_more_before);
    assert_eq!(
        page.versions
            .iter()
            .map(|v| v.message_id_hex.as_str())
            .collect::<Vec<_>>(),
        ["edit-3", "edit-4"]
    );
    let cursor = (
        page.versions[0].edited_at,
        page.versions[0].message_id_hex.clone(),
    );
    store
        .record_app_event(&delete("retract", "alice", "edit-4", 9))
        .unwrap();
    assert_eq!(
        store
            .timeline_message(&group, "target")
            .unwrap()
            .unwrap()
            .plaintext,
        "body 3"
    );
    let before = list(&store);
    store.rebuild_message_timeline_for_group(&group).unwrap();
    assert_eq!(list(&store), before);
    let page = store
        .message_edit_history(&group, "target", Some(cursor), 2)
        .unwrap();
    assert_eq!(
        page.versions
            .iter()
            .map(|v| v.message_id_hex.as_str())
            .collect::<Vec<_>>(),
        ["edit-1", "edit-2"]
    );
    store
        .record_app_event(&delete("delete-target", "alice", "target", 10))
        .unwrap();
    let row = store.timeline_message(&group, "target").unwrap().unwrap();
    assert!(row.deleted && row.plaintext.is_empty() && row.edit.is_none());
    assert!(
        store
            .message_edit_history(&group, "target", None, 100)
            .unwrap()
            .versions
            .is_empty()
    );
    for limit in [0, 101] {
        let refused = store.message_edit_history(&group, "target", None, limit);
        assert!(
            matches!(&refused, Err(StorageError::Serialization(message))
                if message == "edit history limit must be 1..=100"),
            "{refused:?}"
        );
    }
}

#[test]
fn pruning_accepted_edit_reverts_surviving_target_and_history() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let group = "11".repeat(32);
    store
        .record_app_event(&chat("target", "alice", 100, "original"))
        .unwrap();
    store
        .record_app_event(&edit("edit", "alice", "target", 10, "edited"))
        .unwrap();
    store
        .prune_app_events_before(&group, 50, "local", &|_, _| false)
        .unwrap();
    let row = store.timeline_message(&group, "target").unwrap().unwrap();
    assert_eq!(row.plaintext, "original");
    assert!(row.edit.is_none());
    assert!(
        store
            .message_edit_history(&group, "target", None, 10)
            .unwrap()
            .versions
            .is_empty()
    );

    // The mirror case: an expiring message takes every edit of it along, even
    // one recorded after the cutoff, because the edit holds its new text.
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    app.record_app_event(&chat("expiring", "alice", 10, "original"))
        .unwrap();
    app.record_app_event(&edit("late-edit", "alice", "expiring", 100, "new text"))
        .unwrap();
    assert_eq!(
        app.prune_app_events_before(&group, 50, "local", &|_, _| false)
            .unwrap(),
        2
    );
    let conn = store.lock().unwrap();
    let count = |sql: &str| conn.query_row(sql, [], |row| row.get::<_, i64>(0)).unwrap();
    assert_eq!(
        count("SELECT COUNT(*) FROM app_events WHERE message_id_hex = 'late-edit'"),
        0
    );
    assert_eq!(
        count(
            "SELECT COUNT(*) FROM message_modifier_edges WHERE modifier_message_id_hex = 'late-edit'"
        ),
        0
    );
}

#[test]
fn secure_prune_hands_the_host_only_well_formed_media_hashes() {
    // The host deletes cached files named by these hashes, and a peer writes
    // the imeta values, so only 64-hex values, lowercased, may reach it.
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let mut message = chat("media", "alice", 10, "");
    message.tags = ["../../x".to_owned(), "abc".to_owned(), "AB".repeat(32)]
        .into_iter()
        .map(|hash| {
            vec![
                "imeta".to_owned(),
                "m image/png".to_owned(),
                format!("ciphertext_sha256 {hash}"),
            ]
        })
        .collect();
    store.record_app_event(&message).unwrap();

    let pruned = store
        .secure_prune_app_events_before(&"11".repeat(32), 50, "local", &|_, _| false)
        .unwrap();

    assert_eq!(pruned.pruned_messages, 1);
    assert_eq!(pruned.media_ciphertext_sha256, vec!["ab".repeat(32)]);
}

/// Regression for #3798: secure prune must also remove invalidated local edits
/// targeting a pruned root message, and scrub TEXT columns with their UTF-8
/// byte length (`octet_length`) rather than character count (`length`).
#[test]
fn secure_prune_removes_invalidated_local_edits_and_scrubs_utf8_byte_lengths() {
    let account = SqliteAccountStorage::in_memory().unwrap();
    let app = account.app_storage();
    let group = "11".repeat(32);

    let root_text = "🔥🎉🚀秘密メッセージ"; // 10 chars, 34 UTF-8 bytes
    assert_ne!(root_text.len(), root_text.chars().count());
    let mut root = chat("root-utf8", "alice", 10, root_text);
    root.tags = vec![vec!["note".to_owned(), "秘密🔥".to_owned()]];
    let root_tags_json = serde_json::to_string(&root.tags).unwrap();
    assert_ne!(root_tags_json.len(), root_tags_json.chars().count());
    app.record_app_event(&root).unwrap();

    let edit_text = "秘密の編集🔥"; // 6 chars, 19 UTF-8 bytes
    let failed_edit = edit("failed-edit", "alice", "root-utf8", 20, edit_text);
    app.record_app_event(&failed_edit).unwrap();
    app.invalidate_app_event_by_message_id(&group, "failed-edit", "local_publish_failed")
        .unwrap();

    // Capture the zeroblob byte lengths written by the scrub UPDATEs before
    // the subsequent DELETE removes the rows.
    account
        .lock()
        .unwrap()
        .execute_batch(
            "CREATE TEMP TABLE scrub_audit (
                tbl TEXT NOT NULL,
                message_id_hex TEXT NOT NULL,
                plaintext_bytes INTEGER NOT NULL,
                tags_bytes INTEGER NOT NULL
             );
             CREATE TEMP TRIGGER audit_app_events_scrub
             AFTER UPDATE ON app_events
             WHEN typeof(NEW.plaintext) = 'blob'
             BEGIN
                 INSERT INTO scrub_audit VALUES (
                     'app_events', NEW.message_id_hex, length(NEW.plaintext), length(NEW.tags_json)
                 );
             END;
             CREATE TEMP TRIGGER audit_timeline_scrub
             AFTER UPDATE ON message_timeline
             WHEN typeof(NEW.plaintext) = 'blob'
             BEGIN
                 INSERT INTO scrub_audit VALUES (
                     'message_timeline', NEW.message_id_hex, length(NEW.plaintext), length(NEW.tags_json)
                 );
             END;",
        )
        .unwrap();

    let pruned = app
        .secure_prune_app_events_before(&group, 15, "local", &|_, _| false)
        .unwrap();
    assert_eq!(pruned.pruned_messages, 2);

    let remaining_failed_edit: i64 = account
        .lock()
        .unwrap()
        .query_row(
            "SELECT count(*) FROM app_events WHERE group_id_hex = ?1 AND message_id_hex = 'failed-edit'",
            params![&group],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        remaining_failed_edit, 0,
        "invalidated local edit targeting pruned root must be deleted from app_events"
    );

    let scrubbed: Vec<(String, String, i64, i64)> = account
        .lock()
        .unwrap()
        .prepare("SELECT tbl, message_id_hex, plaintext_bytes, tags_bytes FROM scrub_audit ORDER BY tbl, message_id_hex")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(
        scrubbed.contains(&(
            "app_events".to_owned(),
            "root-utf8".to_owned(),
            root_text.len() as i64,
            root_tags_json.len() as i64,
        )),
        "app_events scrub must zero full UTF-8 byte lengths: {scrubbed:?}"
    );
    assert!(
        scrubbed.contains(&(
            "app_events".to_owned(),
            "failed-edit".to_owned(),
            edit_text.len() as i64,
            serde_json::to_string(&failed_edit.tags).unwrap().len() as i64,
        )),
        "invalidated edit scrub must zero full UTF-8 byte lengths: {scrubbed:?}"
    );
    assert!(
        scrubbed.contains(&(
            "message_timeline".to_owned(),
            "root-utf8".to_owned(),
            root_text.len() as i64,
            root_tags_json.len() as i64,
        )),
        "message_timeline scrub must zero full UTF-8 byte lengths: {scrubbed:?}"
    );
}

#[test]
fn accepted_edit_projection_and_history_survive_encrypted_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("edits.sqlite");
    let key = crate::SqlCipherKey::raw([0x3e; 32]);
    let group = "11".repeat(32);
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    store
        .app_storage()
        .record_app_event(&chat("target", "alice", 1, "original"))
        .unwrap();
    store
        .app_storage()
        .record_app_event(&edit("edit", "alice", "target", 2, "replacement"))
        .unwrap();
    let expected = store
        .app_storage()
        .timeline_message(&group, "target")
        .unwrap()
        .unwrap();
    store.close().unwrap();
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    assert_eq!(
        store
            .app_storage()
            .timeline_message(&group, "target")
            .unwrap()
            .unwrap(),
        expected
    );
    assert_eq!(
        store
            .app_storage()
            .message_edit_history(&group, "target", None, 1)
            .unwrap()
            .versions[0]
            .plaintext,
        "replacement"
    );
    store.close().unwrap();
}

#[test]
fn system_reactions_survive_replay_reopen_and_retract_without_replacing_target() {
    use cgka_traits::app_event::group_system_event_material;
    use cgka_traits::engine::GroupStateChange;
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("system-reactions.sqlite");
    let key = crate::SqlCipherKey::raw([0x3f; 32]);
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let group = cgka_traits::GroupId::new(vec![0x11; 32]);
    let actor = cgka_traits::MemberId::new(vec![0x22; 32]);
    let material = group_system_event_material(
        &group,
        3,
        Some(&actor),
        &GroupStateChange::MemberAdded {
            member: cgka_traits::MemberId::new(vec![0x33; 32]),
        },
    )
    .unwrap();
    let mut system =
        group_system_from_commit(&material.message_id_hex, "member_added", 10, "origin");
    system.sender = material.sender;
    system.plaintext = material.content;
    system.tags = material.tags;
    system.source_epoch = Some(3);
    store.app_storage().record_app_event(&system).unwrap();
    let baseline = store
        .app_storage()
        .timeline_message(&system.group_id_hex, &system.message_id_hex)
        .unwrap()
        .unwrap();
    let react = reaction("reaction", "bob", &system.message_id_hex, 20, "👍");
    for _ in 0..2 {
        let update = store.app_storage().record_app_event(&react).unwrap();
        assert!(update.changes.iter().any(|change| matches!(change,
            TimelineMessageChange::Upsert { message, .. } if message.message_id_hex == system.message_id_hex)));
        store.app_storage().record_app_event(&system).unwrap();
    }
    let expected = store
        .app_storage()
        .timeline_message(&system.group_id_hex, &system.message_id_hex)
        .unwrap()
        .unwrap();
    assert_eq!(expected.reactions.user_reactions.len(), 1);
    assert_eq!(expected.reactions.by_emoji["👍"], ["bob"]);
    let mut unchanged = expected.clone();
    unchanged.reactions = baseline.reactions.clone();
    assert_eq!(unchanged, baseline, "only the reaction summary changes");
    store
        .app_storage()
        .rebuild_message_timeline_for_group(&system.group_id_hex)
        .unwrap();
    store.close().unwrap();
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let page = store
        .app_storage()
        .message_timeline(TimelineMessageQuery {
            group_id_hex: Some(system.group_id_hex.clone()),
            pagination: TimelinePagination {
                limit: Some(1),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert_eq!(page.messages, [expected]);
    assert!(!page.has_more_before && !page.has_more_after);
    store
        .app_storage()
        .record_app_event(&delete("forged-retract", "carol", "reaction", 21))
        .unwrap();
    assert_eq!(
        list(&store.app_storage())[0].reactions.user_reactions.len(),
        1
    );
    for _ in 0..2 {
        store
            .app_storage()
            .record_app_event(&delete("retract", "bob", "reaction", 22))
            .unwrap();
        store.app_storage().record_app_event(&react).unwrap();
        store
            .app_storage()
            .rebuild_message_timeline_for_group(&system.group_id_hex)
            .unwrap();
        assert_eq!(
            list(&store.app_storage()).as_slice(),
            std::slice::from_ref(&baseline)
        );
    }
    store.close().unwrap();
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    assert_eq!(list(&store.app_storage()), [baseline]);
    store.close().unwrap();
}

/// Reply previews serialized before sticker tags were carried have no `tags`
/// key; they must still decode, with no tags.
#[test]
fn reply_preview_without_tags_still_deserializes() {
    let legacy = serde_json::json!({
        "message_id_hex": "aa",
        "sender": "bb",
        "plaintext": "hello",
        "kind": 9,
        "source_epoch": null,
        "media": null,
        "agent_text_stream": null,
        "deleted": false,
        "invalidation_status": null,
    });
    let preview: TimelineReplyPreview = serde_json::from_value(legacy).unwrap();
    assert!(preview.tags.is_empty());
    assert_eq!(preview.deletion_source, DeletionSource::default());
}

/// An own send that has not been accepted by a relay.
fn own_send(id: &str, at: u64) -> StoredAppEvent {
    let mut event = chat(id, "me", at, "hello");
    event.direction = "sent".to_owned();
    event.source_message_id_hex = None;
    event
}

/// The trigger an update reported for one row, if it reported the row.
fn trigger_for(
    update: &TimelineProjectionUpdate,
    message_id_hex: &str,
) -> Option<TimelineUpdateTrigger> {
    update.changes.iter().find_map(|change| match change {
        TimelineMessageChange::Upsert { trigger, message }
            if message.message_id_hex == message_id_hex =>
        {
            Some(trigger.clone())
        }
        _ => None,
    })
}

/// The row's delivery fields: invalidation reason and recipient confirmation.
fn delivery(store: &SqliteAppStorage, message_id_hex: &str) -> (Option<String>, bool) {
    let row = store
        .timeline_message(&"11".repeat(32), message_id_hex)
        .unwrap()
        .expect("timeline row");
    (row.invalidation_status, row.recipient_confirmed)
}

const FAILED: Option<&str> = Some(LOCAL_PUBLISH_FAILED_REASON);

/// mdk#1291: a peer reaction to an old failed send, ingested after a reopen,
/// settles the send durably, says so as a delivery update, and keeps the raw
/// retraction that only a fresh resend may clear.
#[test]
fn peer_reaction_settles_a_failed_send_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("receipt.sqlite");
    let key = crate::SqlCipherKey::raw([0x51; 32]);
    let group = "11".repeat(32);
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    store
        .app_storage()
        .record_app_event(&StoredAppEvent {
            source_epoch: Some(1),
            ..own_send("mine", 1)
        })
        .unwrap();
    store
        .app_storage()
        .invalidate_app_event_by_message_id(&group, "mine", LOCAL_PUBLISH_FAILED_REASON)
        .unwrap();
    store
        .app_storage()
        .record_app_event(&StoredAppEvent {
            source_epoch: Some(2),
            ..chat("later", "peer", 50, "later")
        })
        .unwrap();
    store.close().unwrap();

    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let app = store.app_storage();
    let older_page = |app: &SqliteAppStorage| {
        app.message_timeline(TimelineMessageQuery {
            group_id_hex: Some(group.clone()),
            pagination: TimelinePagination {
                before: Some(50),
                before_message_id: Some("later".to_owned()),
                limit: Some(1),
                ..TimelinePagination::default()
            },
            ..TimelineMessageQuery::default()
        })
        .unwrap()
        .messages
    };
    let page = older_page(&app);
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].message_id_hex, "mine");
    assert_eq!(page[0].invalidation_status.as_deref(), FAILED);
    let update = app
        .record_app_event(&reaction("r1", "peer", "mine", 2, "+"))
        .unwrap();
    assert_eq!(
        trigger_for(&update, "mine"),
        Some(TimelineUpdateTrigger::DeliveryOrSendStateChanged)
    );
    let settled = app.timeline_message(&group, "mine").unwrap().unwrap();
    assert_eq!(older_page(&app), vec![settled.clone()]);
    assert!(settled.recipient_confirmed);
    assert_eq!(settled.invalidation_status, None);
    assert_eq!(
        settled.source_message_id_hex, None,
        "no transport id is invented"
    );
    assert!(
        app.local_publish_failure_is_clearable(&group, "mine")
            .unwrap()
    );

    let update = app
        .record_app_event(&reaction("r2", "peer2", "mine", 3, "!"))
        .unwrap();
    assert_eq!(
        trigger_for(&update, "mine"),
        Some(TimelineUpdateTrigger::ReactionAdded)
    );
    let settled = app.timeline_message(&group, "mine").unwrap().unwrap();
    store.close().unwrap();

    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let app = store.app_storage();
    assert_eq!(
        app.timeline_message(&group, "mine").unwrap().unwrap(),
        settled
    );
    app.rebuild_message_timeline_for_group(&group).unwrap();
    assert_eq!(
        app.timeline_message(&group, "mine").unwrap().unwrap(),
        settled
    );
    store.close().unwrap();
}

/// Only a live reaction from another account on the exact send settles it.
/// Own, unrelated, untagged, invalidated and retracted reactions do not, and a
/// convergence withdrawal stays withdrawn. A peer reaction settles a deleted
/// send too, even one that arrived after the deletion: it proves receipt.
#[test]
fn only_a_live_peer_reaction_on_the_exact_send_settles_it() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let group = "11".repeat(32);
    for (id, reason) in [
        ("failed", LOCAL_PUBLISH_FAILED_REASON),
        ("losing", "LosingBranch"),
        ("retracted", LOCAL_PUBLISH_FAILED_REASON),
        ("gone", LOCAL_PUBLISH_FAILED_REASON),
    ] {
        store.record_app_event(&own_send(id, 1)).unwrap();
        store
            .invalidate_app_event_by_message_id(&group, id, reason)
            .unwrap();
    }
    let failed = (FAILED.map(str::to_owned), false);

    store
        .record_app_event(&reaction("own", "me", "failed", 2, "+"))
        .unwrap();
    store
        .record_app_event(&reaction("elsewhere", "peer", "unrelated", 3, "+"))
        .unwrap();
    let mut untagged = reaction("untagged", "peer", "failed", 4, "+");
    untagged.tags.clear();
    store.record_app_event(&untagged).unwrap();
    let mut malformed = reaction("malformed", "peer", "failed", 4, "+");
    malformed.tags = vec![vec![EVENT_REF_TAG.to_owned()]];
    store.record_app_event(&malformed).unwrap();
    assert_eq!(delivery(&store, "failed"), failed);

    store
        .record_app_event(&reaction("lost", "peer", "failed", 5, "+"))
        .unwrap();
    assert_eq!(delivery(&store, "failed"), (None, true));
    let update = store
        .invalidate_app_event_by_message_id(&group, "lost", "LosingBranch")
        .unwrap()
        .expect("projection update");
    assert_eq!(
        trigger_for(&update, "failed"),
        Some(TimelineUpdateTrigger::DeliveryOrSendStateChanged)
    );
    assert_eq!(delivery(&store, "failed"), failed);

    store
        .record_app_event(&reaction("on_losing", "peer", "losing", 6, "+"))
        .unwrap();
    assert_eq!(
        delivery(&store, "losing"),
        (Some("LosingBranch".to_owned()), false)
    );

    store
        .record_app_event(&reaction("taken_back", "peer", "retracted", 7, "+"))
        .unwrap();
    assert_eq!(delivery(&store, "retracted"), (None, true));
    let update = store
        .record_app_event(&delete("undo", "peer", "taken_back", 8))
        .unwrap();
    assert_eq!(
        trigger_for(&update, "retracted"),
        Some(TimelineUpdateTrigger::DeliveryOrSendStateChanged)
    );
    assert_eq!(delivery(&store, "retracted"), failed);

    store
        .record_app_event(&delete("erase", "me", "gone", 9))
        .unwrap();
    store
        .record_app_event(&reaction("late", "peer", "gone", 10, "+"))
        .unwrap();
    assert_eq!(delivery(&store, "gone"), (None, true));
    assert!(
        store
            .timeline_message(&group, "gone")
            .unwrap()
            .unwrap()
            .deleted
    );
}

/// A pending send a peer reacted to is delivered, and the terminal-group sweep
/// that fails pending sends does not fail it again.
#[test]
fn terminal_sweep_settles_a_pending_send_a_peer_reacted_to() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let group = "11".repeat(32);
    store.record_app_event(&own_send("pending", 1)).unwrap();
    store
        .record_app_event(&reaction("seen", "peer", "pending", 2, "+"))
        .unwrap();
    assert_eq!(
        delivery(&store, "pending"),
        (None, false),
        "pending stays pending"
    );

    store
        .invalidate_pending_sent_app_events_for_group(&group, LOCAL_PUBLISH_FAILED_REASON)
        .unwrap();
    assert_eq!(delivery(&store, "pending"), (None, true));
}

/// A failed row a relay accepted afterwards (a late acceptance in a terminal
/// group keeps the retraction) is not settled: it has a transport id, and the
/// contract says a confirmed row has none.
#[test]
fn a_relay_accepted_failed_send_is_not_settled() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let group = "11".repeat(32);
    store.record_app_event(&own_send("mine", 1)).unwrap();
    store
        .invalidate_app_event_by_message_id(&group, "mine", LOCAL_PUBLISH_FAILED_REASON)
        .unwrap();
    store
        .finalize_app_event_source_retention(
            &group,
            "mine",
            Some("source-mine"),
            1,
            AppMessageRetentionDecision::new(1, 0),
        )
        .unwrap();
    store
        .record_app_event(&reaction("seen", "peer", "mine", 2, "+"))
        .unwrap();
    let row = store.timeline_message(&group, "mine").unwrap().unwrap();
    assert_eq!(row.source_message_id_hex.as_deref(), Some("source-mine"));
    assert_eq!(row.invalidation_status.as_deref(), FAILED);
    assert!(!row.recipient_confirmed);
}

/// Deleting a settled send reports the deletion, not a delivery change.
#[test]
fn deleting_a_settled_send_reports_the_deletion() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let group = "11".repeat(32);
    store.record_app_event(&own_send("mine", 1)).unwrap();
    store
        .invalidate_app_event_by_message_id(&group, "mine", LOCAL_PUBLISH_FAILED_REASON)
        .unwrap();
    store
        .record_app_event(&reaction("seen", "peer", "mine", 2, "+"))
        .unwrap();
    assert_eq!(delivery(&store, "mine"), (None, true));
    let update = store
        .record_app_event(&delete("gone", "me", "mine", 3))
        .unwrap();
    assert_eq!(
        trigger_for(&update, "mine"),
        Some(TimelineUpdateTrigger::MessageDeleted)
    );
}

/// Migration 0173's frozen backfill settles exactly the rows the live
/// projector settles, so an upgraded database reads like a fresh one.
#[test]
fn migration_backfill_matches_the_live_projection() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let group = "11".repeat(32);
    for (id, reason) in [
        ("peer", Some(LOCAL_PUBLISH_FAILED_REASON)),
        ("own", Some(LOCAL_PUBLISH_FAILED_REASON)),
        ("losing", Some("LosingBranch")),
        ("retracted", Some(LOCAL_PUBLISH_FAILED_REASON)),
        ("pending", None),
        ("quiet", Some(LOCAL_PUBLISH_FAILED_REASON)),
    ] {
        store.record_app_event(&own_send(id, 1)).unwrap();
        if let Some(reason) = reason {
            store
                .invalidate_app_event_by_message_id(&group, id, reason)
                .unwrap();
        }
    }
    store
        .record_app_event(&reaction("r_peer", "peer", "peer", 2, "+"))
        .unwrap();
    store
        .record_app_event(&reaction("r_own", "me", "own", 3, "+"))
        .unwrap();
    store
        .record_app_event(&reaction("r_losing", "peer", "losing", 4, "+"))
        .unwrap();
    store
        .record_app_event(&reaction("r_retracted", "peer", "retracted", 5, "+"))
        .unwrap();
    store
        .record_app_event(&delete("d_retracted", "peer", "r_retracted", 6))
        .unwrap();
    store
        .record_app_event(&reaction("r_pending", "peer", "pending", 7, "+"))
        .unwrap();
    let live = list(&store);
    assert_eq!(
        live.iter().filter(|row| row.recipient_confirmed).count(),
        1,
        "only the peer-reacted failed send"
    );

    {
        let conn = store.lock().unwrap();
        conn.execute_batch(
            "UPDATE message_timeline
             SET recipient_confirmed = 0,
                 invalidation_status = (
                     SELECT CASE WHEN source.invalidated = 1 THEN source.invalidation_reason END
                     FROM app_events AS source
                     WHERE source.group_id_hex = message_timeline.group_id_hex
                       AND source.message_id_hex = message_timeline.message_id_hex
                 )",
        )
        .unwrap();
        let pre_fix = timeline_records_by_ids_tx(
            &conn,
            &group,
            BTreeSet::from(["peer".to_owned(), "pending".to_owned()]),
        )
        .unwrap();
        assert!(
            pre_fix.iter().all(|row| !row.recipient_confirmed),
            "rows are back in the pre-0173 shape"
        );
        crate::base::migrations::rerun_recipient_confirmed_settle(&conn).unwrap();
    }
    assert_eq!(list(&store), live);
}

/// Migration 0204's frozen settle and drop leaves exactly the rows the live
/// projector leaves for deleted failed sends, so an upgraded database reads
/// like a fresh one.
#[test]
fn deleted_failed_send_migration_matches_the_live_projection() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let group = "11".repeat(32);
    for id in ["quiet", "seen", "retracted", "kept", "second"] {
        store.record_app_event(&own_send(id, 1)).unwrap();
        store
            .invalidate_app_event_by_message_id(&group, id, LOCAL_PUBLISH_FAILED_REASON)
            .unwrap();
    }
    for target in ["seen", "retracted"] {
        store
            .record_app_event(&reaction(&format!("r_{target}"), "peer", target, 2, "+"))
            .unwrap();
    }
    // A reaction applies to its first `e` tag only: naming "second" after
    // another message confirms nothing.
    let mut elsewhere = reaction("r_second", "peer", "elsewhere", 2, "+");
    elsewhere
        .tags
        .push(vec![EVENT_REF_TAG.to_owned(), "second".to_owned()]);
    store.record_app_event(&elsewhere).unwrap();
    store
        .record_app_event(&delete("d_reaction", "peer", "r_retracted", 3))
        .unwrap();
    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO kept_recipient_receipts (group_id_hex, message_id_hex) VALUES (?1, 'kept')",
            [&group],
        )
        .unwrap();
    for id in ["quiet", "seen", "retracted", "kept", "second"] {
        store
            .record_app_event(&delete(&format!("d_{id}"), "me", id, 4))
            .unwrap();
    }
    let live = list(&store);
    let live_ids = live
        .iter()
        .map(|row| row.message_id_hex.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        live_ids,
        ["kept", "seen"],
        "confirmed sends keep a placeholder"
    );

    {
        // The pre-0204 shape: every deleted failed send has a row, unsettled.
        let conn = store.lock().unwrap();
        for id in ["quiet", "retracted", "second"] {
            conn.execute(
                "INSERT INTO message_timeline (
                    group_id_hex, message_id_hex, source_message_id_hex, direction, sender,
                    plaintext, kind, tags_json, timeline_at, received_at, reactions_json,
                    deleted, invalidation_status
                 ) SELECT ?1, ?2, NULL, 'sent', 'me', '', 9, '[]', 1, 1, reactions_json, 1, ?3
                   FROM message_timeline WHERE group_id_hex = ?1 AND message_id_hex = 'kept'",
                rusqlite::params![group, id, LOCAL_PUBLISH_FAILED_REASON],
            )
            .unwrap();
        }
        conn.execute(
            "UPDATE message_timeline SET invalidation_status = ?1, recipient_confirmed = 0
             WHERE message_id_hex IN ('seen', 'kept')",
            [LOCAL_PUBLISH_FAILED_REASON],
        )
        .unwrap();
        crate::base::migrations::rerun_deleted_failed_sends(&conn).unwrap();
    }
    assert_eq!(list(&store), live);
}

/// Replies quoting a send carry its delivery in their preview, so settling the
/// send updates them in the same projection update.
#[test]
fn settling_a_send_updates_the_replies_that_quote_it() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let group = "11".repeat(32);
    store.record_app_event(&own_send("mine", 1)).unwrap();
    store
        .invalidate_app_event_by_message_id(&group, "mine", LOCAL_PUBLISH_FAILED_REASON)
        .unwrap();
    store
        .record_app_event(&reply("answer", "peer", "mine", 2, "ok"))
        .unwrap();
    let quoted_status = |message: &TimelineMessageRecord| {
        message
            .reply_preview
            .as_ref()
            .expect("reply preview")
            .invalidation_status
            .clone()
    };
    let answer = store.timeline_message(&group, "answer").unwrap().unwrap();
    assert_eq!(quoted_status(&answer).as_deref(), FAILED);

    let update = store
        .record_app_event(&reaction("seen", "peer", "mine", 3, "+"))
        .unwrap();
    let answer = update
        .messages
        .iter()
        .find(|message| message.message_id_hex == "answer")
        .expect("the quoting reply is in the update");
    assert_eq!(quoted_status(answer), None);
    assert_eq!(
        trigger_for(&update, "answer"),
        Some(TimelineUpdateTrigger::ReplyPreviewChanged)
    );

    // The peer retracts the reaction: the send is unconfirmed again, and so is
    // every quote of it.
    let update = store
        .record_app_event(&delete("undo", "peer", "seen", 4))
        .unwrap();
    let answer = update
        .messages
        .iter()
        .find(|message| message.message_id_hex == "answer")
        .expect("the quoting reply is in the retraction's update");
    assert_eq!(quoted_status(answer).as_deref(), FAILED);
    assert_eq!(
        trigger_for(&update, "answer"),
        Some(TimelineUpdateTrigger::ReplyPreviewChanged)
    );
    assert_eq!(
        trigger_for(&update, "mine"),
        Some(TimelineUpdateTrigger::DeliveryOrSendStateChanged)
    );

    // Convergence withdraws the retraction: the reaction stands again.
    let update = store
        .invalidate_app_event_by_message_id(&group, "undo", "LosingBranch")
        .unwrap()
        .expect("projection update");
    let answer = update
        .messages
        .iter()
        .find(|message| message.message_id_hex == "answer")
        .expect("the quoting reply is in the invalidation's update");
    assert_eq!(quoted_status(answer), None);
    assert_eq!(
        trigger_for(&update, "answer"),
        Some(TimelineUpdateTrigger::ReplyPreviewChanged)
    );
}

/// One delete that retracts the confirming reaction and also deletes a reply
/// quoting the send reports that reply as deleted, not as a preview change,
/// and so does withdrawing that delete.
#[test]
fn deleting_the_reaction_and_a_quoting_reply_together_keeps_the_deletion() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let group = "11".repeat(32);
    store.record_app_event(&own_send("mine", 1)).unwrap();
    store
        .invalidate_app_event_by_message_id(&group, "mine", LOCAL_PUBLISH_FAILED_REASON)
        .unwrap();
    store
        .record_app_event(&reaction("seen", "peer", "mine", 2, "+"))
        .unwrap();
    store
        .record_app_event(&reply("answer", "peer", "mine", 3, "ok"))
        .unwrap();
    assert!(
        store
            .timeline_message(&group, "mine")
            .unwrap()
            .unwrap()
            .recipient_confirmed
    );

    let mut both = delete("undo", "peer", "seen", 4);
    both.tags
        .push(vec![EVENT_REF_TAG.to_owned(), "answer".to_owned()]);
    let update = store.record_app_event(&both).unwrap();
    assert_eq!(
        trigger_for(&update, "mine"),
        Some(TimelineUpdateTrigger::DeliveryOrSendStateChanged)
    );
    assert_eq!(
        trigger_for(&update, "answer"),
        Some(TimelineUpdateTrigger::MessageDeleted)
    );

    let restored = store
        .invalidate_app_event_by_message_id(&group, "undo", "LosingBranch")
        .unwrap()
        .expect("projection update");
    assert_eq!(
        trigger_for(&restored, "mine"),
        Some(TimelineUpdateTrigger::DeliveryOrSendStateChanged)
    );
    assert_ne!(
        trigger_for(&restored, "answer"),
        Some(TimelineUpdateTrigger::ReplyPreviewChanged),
        "the restored reply keeps the trigger for its own change"
    );
}

/// A reaction on a message whose delivery it cannot change leaves the replies
/// quoting that message alone.
#[test]
fn reactions_that_settle_nothing_leave_replies_alone() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let mut accepted = own_send("accepted", 1);
    accepted.source_message_id_hex = Some("source-accepted".to_owned());
    store.record_app_event(&accepted).unwrap();
    store
        .record_app_event(&chat("theirs", "peer", 2, "hi"))
        .unwrap();
    for target in ["accepted", "theirs"] {
        store
            .record_app_event(&reply(&format!("re-{target}"), "peer", target, 3, "ok"))
            .unwrap();
        let update = store
            .record_app_event(&reaction(&format!("r-{target}"), "peer", target, 4, "+"))
            .unwrap();
        assert!(
            update
                .messages
                .iter()
                .all(|message| message.message_id_hex != format!("re-{target}")),
            "a reaction on {target} must not re-emit its replies"
        );
    }
}

fn removed_as_cleared(update: &TimelineProjectionUpdate, message_id_hex: &str) -> bool {
    update.changes.iter().any(|change| {
        matches!(
            change,
            TimelineMessageChange::Remove {
                message_id_hex: id,
                reason: TimelineRemoveReason::Cleared,
            } if id == message_id_hex
        )
    })
}

/// A send that reached no one leaves the timeline when its author deletes it,
/// in the live update and on a rebuild. A delivered send keeps its placeholder.
#[test]
fn deleting_a_failed_send_drops_its_row() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let group = "11".repeat(32);
    store.record_app_event(&own_send("failed", 1)).unwrap();
    store
        .invalidate_app_event_by_message_id(&group, "failed", LOCAL_PUBLISH_FAILED_REASON)
        .unwrap();
    store
        .record_app_event(&StoredAppEvent {
            source_message_id_hex: Some("source-delivered".to_owned()),
            ..own_send("delivered", 2)
        })
        .unwrap();

    let own_delete = |id: &str, target: &str| StoredAppEvent {
        direction: "sent".to_owned(),
        source_message_id_hex: None,
        ..delete(id, "me", target, 3)
    };
    let update = store
        .record_app_event(&own_delete("delete-failed", "failed"))
        .unwrap();
    assert!(
        removed_as_cleared(&update, "failed"),
        "{:?}",
        update.changes
    );
    assert!(store.timeline_message(&group, "failed").unwrap().is_none());
    store
        .record_app_event(&own_delete("delete-delivered", "delivered"))
        .unwrap();
    assert!(
        store
            .timeline_message(&group, "delivered")
            .unwrap()
            .expect("a delivered send keeps its placeholder")
            .deleted
    );

    store.rebuild_message_timeline_for_group(&group).unwrap();
    assert!(store.timeline_message(&group, "failed").unwrap().is_none());
    assert!(
        store
            .timeline_message(&group, "delivered")
            .unwrap()
            .is_some()
    );
}

/// Discard drops a failed own send and reports its removal. A pending,
/// delivered, received or peer-confirmed row is not a failed send: discard
/// leaves it alone.
#[test]
fn discard_drops_only_a_failed_send() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let group = "11".repeat(32);
    let discard = |id: &str| {
        store
            .discard_failed_send(&group, id, "me", &no_mentions)
            .unwrap()
    };
    for id in ["failed", "confirmed"] {
        store.record_app_event(&own_send(id, 1)).unwrap();
        store
            .invalidate_app_event_by_message_id(&group, id, LOCAL_PUBLISH_FAILED_REASON)
            .unwrap();
    }
    store
        .record_app_event(&reaction("peer-reaction", "peer", "confirmed", 2, "+"))
        .unwrap();
    store.record_app_event(&own_send("pending", 3)).unwrap();
    store
        .record_app_event(&StoredAppEvent {
            source_message_id_hex: Some("source-delivered".to_owned()),
            ..own_send("delivered", 4)
        })
        .unwrap();
    store
        .record_app_event(&chat("received", "peer", 5, "hi"))
        .unwrap();

    for id in ["confirmed", "pending", "delivered", "received"] {
        assert!(discard(id).is_none(), "{id} is not a failed send");
        assert!(store.timeline_message(&group, id).unwrap().is_some());
    }

    let (outcome, update) = discard("failed").expect("a failed send is discarded");
    assert_eq!(outcome.pruned_messages, 1);
    assert!(
        removed_as_cleared(&update, "failed"),
        "{:?}",
        update.changes
    );
    assert!(store.timeline_message(&group, "failed").unwrap().is_none());
    assert!(
        !store
            .local_message_identity_exists(&group, "failed")
            .unwrap()
    );
    assert!(discard("failed").is_none());
}

/// Discarding a send updates the loaded replies that quote it in the same
/// projection update.
#[test]
fn discarding_a_send_updates_the_replies_that_quote_it() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let group = "11".repeat(32);
    store.record_app_event(&own_send("mine", 1)).unwrap();
    store
        .invalidate_app_event_by_message_id(&group, "mine", LOCAL_PUBLISH_FAILED_REASON)
        .unwrap();
    store
        .record_app_event(&StoredAppEvent {
            direction: "sent".to_owned(),
            ..reply("answer", "me", "mine", 2, "also")
        })
        .unwrap();
    assert!(
        store
            .timeline_message(&group, "answer")
            .unwrap()
            .unwrap()
            .reply_preview
            .is_some()
    );

    let (_, update) = store
        .discard_failed_send(&group, "mine", "me", &no_mentions)
        .unwrap()
        .expect("a failed send is discarded");
    assert!(removed_as_cleared(&update, "mine"), "{:?}", update.changes);
    assert_eq!(
        trigger_for(&update, "answer"),
        Some(TimelineUpdateTrigger::ReplyPreviewChanged)
    );
    let answer = update
        .messages
        .iter()
        .find(|message| message.message_id_hex == "answer")
        .expect("the quoting reply is in the update");
    assert_eq!(
        Some(answer),
        store.timeline_message(&group, "answer").unwrap().as_ref(),
        "the update carries the reply as it now reads"
    );
}

#[test]
fn reinit_multihop_timeline_stitches_pagination_edits_moderation_deletes_and_origin() {
    use cgka_traits::app_event::MARMOT_APP_EVENT_KIND_EDIT;
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let account = SqliteAccountStorage::in_memory().unwrap();
    let app = account.app_storage();
    let g1 = "01".repeat(16);
    let g2 = "02".repeat(16);
    let g3 = "03".repeat(16);

    for (idx, g) in [&g1, &g2, &g3].into_iter().enumerate() {
        account
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                 VALUES (?1, '', 'member', ?2)",
                rusqlite::params![g, i64::try_from((idx + 1) * 100).unwrap()],
            )
            .unwrap();
    }
    for (pred, succ, at) in [(&g1, &g2, 200_u64), (&g2, &g3, 300_u64)] {
        account
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: GroupId::new(hex::decode(pred).unwrap()),
                successor_group_id: GroupId::new(hex::decode(succ).unwrap()),
                old_group_epoch: EpochId(4),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(at),
            })
            .unwrap();
    }
    account.stitch_all_pending_reinit_continuity(350).unwrap();

    let msg_in = |group_id_hex: &str, id: &str, sender: &str, at: u64, text: &str| StoredAppEvent {
        group_id_hex: group_id_hex.to_owned(),
        message_id_hex: id.to_owned(),
        source_message_id_hex: Some(format!("src-{id}")),
        direction: "received".to_owned(),
        sender: sender.to_owned(),
        plaintext: text.to_owned(),
        kind: MARMOT_APP_EVENT_KIND_CHAT,
        tags: Vec::new(),
        source_epoch: Some(1),
        origin_commit_id: Some(format!("c-{id}")),
        moderation_grant: false,
        recorded_at: at,
        received_at: at,
    };

    app.record_app_event(&msg_in(&g1, "g1-m1", "alice", 10, "first in g1"))
        .unwrap();
    app.record_app_event(&msg_in(&g1, "g1-m2", "bob", 20, "to moderate in g1"))
        .unwrap();
    app.record_app_event(&StoredAppEvent {
        kind: MARMOT_APP_EVENT_KIND_EDIT,
        tags: vec![vec![EVENT_REF_TAG.to_owned(), "g1-m1".to_owned()]],
        ..msg_in(&g2, "g2-edit", "alice", 30, "edited from g2")
    })
    .unwrap();
    app.record_app_event(&msg_in(&g2, "g2-m1", "bob", 40, "second hop msg"))
        .unwrap();
    // Ensure the delete event lives on g2
    app.record_app_event(&StoredAppEvent {
        group_id_hex: g2.clone(),
        moderation_grant: true,
        ..delete("g2-mod-del", "admin", "g1-m2", 46)
    })
    .unwrap();
    app.record_app_event(&StoredAppEvent {
        tags: vec![vec![EVENT_REF_TAG.to_owned(), "g1-m1".to_owned()]],
        ..msg_in(&g3, "g3-reply", "carol", 50, "reply from g3 to g1")
    })
    .unwrap();
    app.record_app_event(&StoredAppEvent {
        group_id_hex: g3.clone(),
        ..reaction("g3-rxn", "carol", "g1-m1", 55, "🔥")
    })
    .unwrap();

    // Forward/backward pagination across all 3 hops via both G3 head and G1 legacy id.
    let all_from_g3 = app
        .message_timeline(TimelineMessageQuery {
            group_id_hex: Some(g3.clone()),
            ..Default::default()
        })
        .unwrap();
    let ids: Vec<&str> = all_from_g3
        .messages
        .iter()
        .map(|row| row.message_id_hex.as_str())
        .collect();
    assert_eq!(ids, vec!["g1-m1", "g1-m2", "g2-m1", "g3-reply"]);

    let from_g1_alias = app
        .message_timeline(TimelineMessageQuery {
            group_id_hex: Some(g1.clone()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(from_g1_alias.messages, all_from_g3.messages);

    let g1_m1 = &all_from_g3.messages[0];
    assert_eq!(g1_m1.plaintext, "edited from g2");
    assert!(g1_m1.edit.is_some());
    assert_eq!(g1_m1.reactions.user_reactions.len(), 1);
    assert_eq!(g1_m1.reactions.user_reactions[0].emoji, "🔥");

    let g1_m2 = &all_from_g3.messages[1];
    assert!(g1_m2.deleted, "G2 moderator delete must delete G1 message");

    let g3_reply = &all_from_g3.messages[3];
    assert_eq!(
        g3_reply
            .reply_preview
            .as_ref()
            .map(|p| p.plaintext.as_str()),
        Some("edited from g2")
    );

    // Cursor pagination across hop boundary (`Before` cursor at g2-m1).
    let before_page = app
        .message_timeline(TimelineMessageQuery {
            group_id_hex: Some(g3.clone()),
            pagination: TimelinePagination {
                before: Some(all_from_g3.messages[2].timeline_at),
                before_message_id: Some("g2-m1".to_owned()),
                limit: Some(2),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        before_page
            .messages
            .iter()
            .map(|r| r.message_id_hex.as_str())
            .collect::<Vec<_>>(),
        vec!["g1-m1", "g1-m2"]
    );

    // Stored timeline rows retain their origin hop group_id_hex.
    let origin_group = |message_id_hex: &str| -> String {
        account
            .lock()
            .unwrap()
            .query_row(
                "SELECT group_id_hex FROM message_timeline WHERE message_id_hex = ?1",
                [message_id_hex],
                |row| row.get(0),
            )
            .unwrap()
    };
    assert_eq!(origin_group("g1-m1"), g1);
    assert_eq!(origin_group("g2-m1"), g2);

    // Rebuilding G3 rebuilds the full chain consistently.
    app.rebuild_message_timeline_for_group(&g3).unwrap();
    let rebuilt = app
        .message_timeline(TimelineMessageQuery {
            group_id_hex: Some(g3.clone()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        rebuilt
            .messages
            .iter()
            .map(|row| row.message_id_hex.as_str())
            .collect::<Vec<_>>(),
        vec!["g1-m1", "g1-m2", "g2-m1", "g3-reply"]
    );
    assert!(rebuilt.messages[0].edit.is_some());
    assert!(rebuilt.messages[1].deleted);
}

#[test]
fn reinit_lineage_hop_index_orders_canonical_key_across_epoch_reset_and_discard_failed_send() {
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let account = SqliteAccountStorage::in_memory().unwrap();
    let app = account.app_storage();
    let g1 = "11".repeat(16);
    let g2 = "22".repeat(16);
    let g3 = "33".repeat(16);
    for (idx, g) in [&g1, &g2, &g3].into_iter().enumerate() {
        account
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                 VALUES (?1, '', 'member', ?2)",
                rusqlite::params![g, i64::try_from((idx + 1) * 100).unwrap()],
            )
            .unwrap();
    }
    for (pred, succ, at) in [(&g1, &g2, 200_u64), (&g2, &g3, 300_u64)] {
        account
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: GroupId::new(hex::decode(pred).unwrap()),
                successor_group_id: GroupId::new(hex::decode(succ).unwrap()),
                old_group_epoch: EpochId(5),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(at),
            })
            .unwrap();
    }
    account.stitch_all_pending_reinit_continuity(350).unwrap();

    let ev = |g: &str, id: &str, epoch: u64, at: u64| StoredAppEvent {
        group_id_hex: g.to_owned(),
        message_id_hex: id.to_owned(),
        source_message_id_hex: Some(format!("src-{id}")),
        source_epoch: Some(epoch),
        direction: "received".to_owned(),
        sender: "alice".to_owned(),
        plaintext: id.to_owned(),
        kind: MARMOT_APP_EVENT_KIND_CHAT,
        tags: Vec::new(),
        recorded_at: at,
        received_at: at,
        origin_commit_id: Some(format!("c-{id}")),
        moderation_grant: false,
    };
    app.record_app_event(&ev(&g1, "m-g1-hi", 5, 10)).unwrap();
    app.record_app_event(&ev(&g2, "m-g2-reset", 0, 20)).unwrap();
    app.record_app_event(&ev(&g3, "m-g3-reset", 0, 30)).unwrap();
    // Retroactive G1 arrival at higher epoch stays before G2/G3 epoch-0 hops.
    app.record_app_event(&ev(&g1, "m-g1-retro", 6, 15)).unwrap();

    let page = app
        .message_timeline(TimelineMessageQuery {
            group_id_hex: Some(g3.clone()),
            ..Default::default()
        })
        .unwrap();
    let ids: Vec<&str> = page
        .messages
        .iter()
        .map(|m| m.message_id_hex.as_str())
        .collect();
    assert_eq!(ids, ["m-g1-hi", "m-g1-retro", "m-g2-reset", "m-g3-reset"]);
    let hops: Vec<u32> = page.messages.iter().map(|m| m.lineage_hop_index).collect();
    assert_eq!(hops, [0, 0, 1, 2]);
    for pair in page.messages.windows(2) {
        assert!(pair[0].canonical_order_key() < pair[1].canonical_order_key());
    }
    let single = app.timeline_message(&g3, "m-g2-reset").unwrap().unwrap();
    assert_eq!(single.lineage_hop_index, 1);
    assert_eq!(
        single.canonical_order_key(),
        page.messages[2].canonical_order_key()
    );

    // Discarding a failed local send from G1 via head G3 works seamlessly.
    let failed = StoredAppEvent {
        group_id_hex: g1.clone(),
        ..own_send("g1-failed", 25)
    };
    app.record_app_event(&failed).unwrap();
    app.invalidate_app_event_by_message_id(&g1, "g1-failed", LOCAL_PUBLISH_FAILED_REASON)
        .unwrap();
    let (outcome, _) = app
        .discard_failed_send(&g3, "g1-failed", "me", &no_mentions)
        .unwrap()
        .expect("failed send from predecessor G1 must discard via G3");
    assert_eq!(outcome.pruned_messages, 1);
    assert!(app.timeline_message(&g3, "g1-failed").unwrap().is_none());
}

fn stitched_timeline_pair() -> (SqliteAccountStorage, String, String) {
    let account = SqliteAccountStorage::in_memory().unwrap();
    let old = "11".repeat(16);
    let head = "44".repeat(16);
    account
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO app_group_reinit_continuity
             (predecessor_group_id_hex, successor_group_id_hex, old_group_epoch, new_ciphersuite, stitched_at)
             VALUES (?1, ?2, 3, 32, 999)",
            params![old, head],
        )
        .unwrap();
    (account, old, head)
}

#[test]
fn exact_timeline_rows_keep_tied_hops_and_apply_membership_filters() {
    let (account, old, head) = stitched_timeline_pair();
    let store = account.app_storage();
    let other = "22".repeat(16);
    for (group, id, sender, body) in [
        (&old, "tied", "alice", "needle predecessor"),
        (&head, "tied", "alice", "needle successor"),
        (&other, "tied", "alice", "needle other group"),
        (&head, "blocked", "bob", "needle but blocked"),
        (&head, "different", "alice", "does not match"),
        (&head, "unrequested", "alice", "needle but not requested"),
    ] {
        let mut event = chat(id, sender, 20, body);
        event.group_id_hex.clone_from(group);
        event.source_message_id_hex = Some(format!("source-{group}-{id}"));
        store.record_app_event(&event).unwrap();
    }
    store
        .adopt_block_list(
            &crate::StoredBlockList {
                event_id: "block-bob".into(),
                event_created_at: 30,
                ..Default::default()
            },
            &[("bob".into(), true)],
            30,
            "local",
            &no_mentions,
        )
        .unwrap();

    let query = TimelineMessageQuery {
        group_id_hex: Some(head.clone()),
        search: Some(" NEEDLE ".into()),
        pagination: TimelinePagination {
            before: Some(1),
            limit: Some(0),
            ..Default::default()
        },
        ..Default::default()
    };
    let keys = [
        (head.clone(), 0, "tied".into()),
        (head.clone(), 1, "tied".into()),
        (other.clone(), 0, "tied".into()),
        (head.clone(), 1, "blocked".into()),
        (head.clone(), 1, "different".into()),
    ];
    let rows = store
        .message_timeline_for_rows(query.clone(), &keys)
        .unwrap();
    assert_eq!(
        rows.iter()
            .map(|row| (
                row.group_id_hex.as_str(),
                row.lineage_hop_index,
                row.plaintext.as_str()
            ))
            .collect::<Vec<_>>(),
        [
            (head.as_str(), 0, "needle predecessor"),
            (head.as_str(), 1, "needle successor"),
        ]
    );

    let rows = store
        .message_timeline_for_rows(
            TimelineMessageQuery {
                group_id_hex: None,
                search_wall_clock: true,
                ..query
            },
            &[keys[0].clone(), keys[2].clone()],
        )
        .unwrap();
    assert_eq!(
        rows.iter()
            .map(|row| (
                row.group_id_hex.as_str(),
                row.lineage_hop_index,
                row.plaintext.as_str()
            ))
            .collect::<Vec<_>>(),
        [
            (head.as_str(), 0, "needle predecessor"),
            (other.as_str(), 0, "needle other group"),
        ]
    );
}

#[test]
fn timeline_through_a_pruned_predecessor_uses_its_order_key_not_a_tied_copy() {
    let (account, old, head) = stitched_timeline_pair();
    let store = account.app_storage();
    let other = "22".repeat(16);
    for (group, id, at, epoch) in [
        (&old, "tied", 20, 2),
        (&old, "previous-epoch", 30, 1),
        (&head, "tied", 20, 0),
        (&other, "tied", 20, 1),
        (&other, "earlier", 10, 1),
        (&other, "oldest", 5, 1),
    ] {
        let mut event = chat(id, "alice", at, "message");
        event.group_id_hex.clone_from(group);
        event.source_epoch = Some(epoch);
        event.source_message_id_hex = Some(format!("source-{group}-{id}"));
        store.record_app_event(&event).unwrap();
    }
    let group_query = TimelineMessageQuery {
        group_id_hex: Some(head.clone()),
        ..Default::default()
    };
    let before = store.message_timeline(group_query.clone()).unwrap();
    let upper = before
        .messages
        .iter()
        .find(|row| row.message_id_hex == "tied" && row.lineage_hop_index == 0)
        .unwrap();
    store
        .secure_prune_app_events_before(&old, 21, "local", &no_mentions)
        .unwrap();
    let through = |query| {
        store
            .message_timeline_through(
                query,
                &upper.group_id_hex,
                upper.lineage_hop_index,
                upper.timeline_at,
                upper.canonical_order_key(),
            )
            .unwrap()
    };
    assert_eq!(ids(&through(group_query)), ["previous-epoch"]);
    let page = through(TimelineMessageQuery {
        search_wall_clock: true,
        pagination: TimelinePagination {
            after: Some(100),
            limit: Some(1),
            ..Default::default()
        },
        ..Default::default()
    });
    assert_eq!(ids(&page), ["earlier"]);
    assert!(page.has_more_before);
}

#[test]
fn reinit_account_search_paginates_stitched_hops_and_stamps_head() {
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let account = SqliteAccountStorage::in_memory().unwrap();
    let app = account.app_storage();
    let g1 = "a1".repeat(16);
    let g2 = "a2".repeat(16);
    let other = "b1".repeat(16);
    for g in [&g1, &g2, &other] {
        account
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                 VALUES (?1, '', 'member', 100)",
                [g],
            )
            .unwrap();
    }
    account
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: GroupId::new(hex::decode(&g1).unwrap()),
            successor_group_id: GroupId::new(hex::decode(&g2).unwrap()),
            old_group_epoch: EpochId(2),
            new_ciphersuite: 0x0021,
            authenticated_at: Timestamp(150),
        })
        .unwrap();
    account.stitch_all_pending_reinit_continuity(200).unwrap();

    for (g, id, at) in [
        (&g1, "s1", 10_u64),
        (&g2, "s2", 20_u64),
        (&other, "s3", 30_u64),
        (&g1, "s4", 40_u64),
    ] {
        app.record_app_event(&StoredAppEvent {
            group_id_hex: g.to_owned(),
            message_id_hex: id.to_owned(),
            source_message_id_hex: Some(format!("src-{id}")),
            source_epoch: Some(1),
            direction: "received".to_owned(),
            sender: "alice".to_owned(),
            plaintext: format!("lineage-needle {id}"),
            kind: MARMOT_APP_EVENT_KIND_CHAT,
            tags: Vec::new(),
            recorded_at: at,
            received_at: at,
            origin_commit_id: Some(format!("c-{id}")),
            moderation_grant: false,
        })
        .unwrap();
    }

    let mut seen = Vec::new();
    let mut cursor: Option<(u64, String, String)> = None;
    loop {
        let page = app
            .message_timeline(TimelineMessageQuery {
                group_id_hex: None,
                search: Some("lineage-needle".to_owned()),
                search_wall_clock: true,
                cursor_group_id: cursor.as_ref().map(|c| c.2.clone()),
                pagination: TimelinePagination {
                    before: cursor.as_ref().map(|c| c.0),
                    before_message_id: cursor.as_ref().map(|c| c.1.clone()),
                    limit: Some(1),
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap();
        if page.messages.is_empty() {
            break;
        }
        assert_eq!(page.messages.len(), 1);
        let row = &page.messages[0];
        if row.message_id_hex == "s1" || row.message_id_hex == "s4" {
            assert_eq!(
                row.group_id_hex, g2,
                "search stamps predecessor hit to head"
            );
        }
        seen.push(row.message_id_hex.clone());
        if !page.has_more_before {
            break;
        }
        cursor = Some((
            row.timeline_at,
            row.message_id_hex.clone(),
            row.group_id_hex.clone(),
        ));
    }
    assert_eq!(seen, ["s4", "s3", "s2", "s1"]);
}

#[test]
fn reinit_presentation_page_validates_predecessor_group_system_provenance() {
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let account = SqliteAccountStorage::in_memory().unwrap();
    let app = account.app_storage();
    let g1 = "c1".repeat(16);
    let g2 = "c2".repeat(16);
    for g in [&g1, &g2] {
        account
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                 VALUES (?1, '', 'member', 100)",
                [g],
            )
            .unwrap();
    }
    account
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: GroupId::new(hex::decode(&g1).unwrap()),
            successor_group_id: GroupId::new(hex::decode(&g2).unwrap()),
            old_group_epoch: EpochId(1),
            new_ciphersuite: 0x0021,
            authenticated_at: Timestamp(150),
        })
        .unwrap();
    account.stitch_all_pending_reinit_continuity(200).unwrap();

    let mut auth_sys = group_system("g1-sys", "member_added", 15);
    auth_sys.group_id_hex = g1.clone();
    auth_sys.source_epoch = Some(2);
    auth_sys.origin_commit_id = Some("c-g1-sys".to_owned());
    app.record_app_event(&auth_sys).unwrap();

    let mut spoof_sys = auth_sys;
    spoof_sys.message_id_hex = "g1-spoof".to_owned();
    spoof_sys.direction = "received".to_owned();
    spoof_sys.source_message_id_hex = Some("src-g1-spoof".to_owned());
    app.record_app_event(&spoof_sys).unwrap();

    // Edited predecessor chat message keeps its original plaintext across the ReInit lineage.
    let mut g1_chat = StoredAppEvent {
        group_id_hex: g1.clone(),
        message_id_hex: "g1-edited".to_owned(),
        source_message_id_hex: Some("src-g1-edited".to_owned()),
        source_epoch: Some(2),
        direction: "received".to_owned(),
        sender: "bb".repeat(32),
        plaintext: "original predecessor mention".to_owned(),
        kind: MARMOT_APP_EVENT_KIND_CHAT,
        tags: vec![],
        recorded_at: 16,
        received_at: 16,
        origin_commit_id: None,
        moderation_grant: false,
    };
    app.record_app_event(&g1_chat).unwrap();
    g1_chat.group_id_hex = g2.clone();
    g1_chat.message_id_hex = "g2-edit".to_owned();
    g1_chat.source_message_id_hex = Some("src-g2-edit".to_owned());
    g1_chat.kind = MARMOT_APP_EVENT_KIND_EDIT;
    g1_chat.plaintext = "edited in successor".to_owned();
    g1_chat.tags = vec![vec!["e".to_owned(), "g1-edited".to_owned()]];
    g1_chat.recorded_at = 17;
    g1_chat.received_at = 17;
    app.record_app_event(&g1_chat).unwrap();

    let timeline_page = app
        .message_timeline(TimelineMessageQuery {
            group_id_hex: Some(g2.clone()),
            ..Default::default()
        })
        .unwrap();
    let presentation = app.conversation_presentation_page(timeline_page).unwrap();
    let by_id: std::collections::HashMap<_, _> = presentation
        .page()
        .messages
        .iter()
        .enumerate()
        .map(|(idx, m)| (m.message_id_hex.as_str(), (idx, m)))
        .collect();
    assert_eq!(
        by_id["g1-sys"]
            .1
            .group_system
            .as_ref()
            .map(|g| g.provenance),
        Some(crate::GroupSystemEventProvenance::AuthenticatedGroupState)
    );
    assert_eq!(
        by_id["g1-spoof"]
            .1
            .group_system
            .as_ref()
            .map(|g| g.provenance),
        Some(crate::GroupSystemEventProvenance::MemberAuthored)
    );
    assert_eq!(by_id["g1-edited"].1.plaintext, "edited in successor");
    assert_eq!(
        presentation.original_plaintext(by_id["g1-edited"].0),
        Some("original predecessor mention")
    );
    assert_eq!(presentation.original_plaintext(by_id["g1-sys"].0), None);
}

#[test]
fn reinit_secure_prune_predecessor_root_scrubs_and_deletes_successor_edits() {
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let account = SqliteAccountStorage::in_memory().unwrap();
    let app = account.app_storage();
    let g1 = "d1".repeat(16);
    let g2 = "d2".repeat(16);
    for g in [&g1, &g2] {
        account
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                 VALUES (?1, '', 'member', 100)",
                [g],
            )
            .unwrap();
    }
    account
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: GroupId::new(hex::decode(&g1).unwrap()),
            successor_group_id: GroupId::new(hex::decode(&g2).unwrap()),
            old_group_epoch: EpochId(2),
            new_ciphersuite: 0x0021,
            authenticated_at: Timestamp(150),
        })
        .unwrap();
    account.stitch_all_pending_reinit_continuity(200).unwrap();

    let root_id = "aa".repeat(32);
    let valid_edit_id = "bb".repeat(32);
    let invalid_edit_id = "cc".repeat(32);

    let mut root = chat(&root_id, "alice", 10, "secret root plaintext");
    root.group_id_hex = g1.clone();
    root.source_epoch = Some(1);
    app.record_app_event(&root).unwrap();

    let mut valid_edit = edit(
        &valid_edit_id,
        "alice",
        &root_id,
        20,
        "secret successor edit plaintext",
    );
    valid_edit.group_id_hex = g2.clone();
    valid_edit.source_epoch = Some(1);
    app.record_app_event(&valid_edit).unwrap();

    // Also include an invalidated local edit in the successor hop.
    let mut invalid_edit = edit(
        &invalid_edit_id,
        "alice",
        &root_id,
        25,
        "secret invalidated successor edit plaintext",
    );
    invalid_edit.group_id_hex = g2.clone();
    invalid_edit.source_message_id_hex = None;
    invalid_edit.source_epoch = None;
    invalid_edit.direction = "sent".to_owned();
    app.record_app_event(&invalid_edit).unwrap();
    app.invalidate_app_event_by_message_id(&g2, &invalid_edit_id, LOCAL_PUBLISH_FAILED_REASON)
        .unwrap();

    assert_eq!(
        app.timeline_message(&g2, &root_id)
            .unwrap()
            .expect("edited root visible")
            .plaintext,
        "secret successor edit plaintext"
    );

    let prune_result = app
        .secure_prune_app_events_before(&g1, 15, "local", &no_mentions)
        .unwrap();
    assert_eq!(prune_result.pruned_messages, 3);

    let conn = account.lock().unwrap();
    for id in [&root_id, &valid_edit_id, &invalid_edit_id] {
        let raw_count: i64 = conn
            .query_row(
                "SELECT count(*) FROM app_events WHERE message_id_hex = ?1",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        let timeline_count: i64 = conn
            .query_row(
                "SELECT count(*) FROM message_timeline WHERE message_id_hex = ?1",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        let edge_count: i64 = conn
            .query_row(
                "SELECT count(*) FROM message_modifier_edges WHERE modifier_message_id_hex = ?1 OR target_message_id_hex = ?1",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(raw_count, 0, "app_events leftover for {id}");
        assert_eq!(timeline_count, 0, "message_timeline leftover for {id}");
        assert_eq!(edge_count, 0, "message_modifier_edges leftover for {id}");
    }
}

#[test]
fn message_origin_group_id_hex_resolves_origin_across_multihop_chain_and_app_events_fallback() {
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let account = SqliteAccountStorage::in_memory().unwrap();
    let app = account.app_storage();
    let g1 = "a1".repeat(16);
    let g2 = "b2".repeat(16);
    let g3 = "c3".repeat(16);
    let solo = "a9".repeat(16);
    let g3_upper = g3.to_ascii_uppercase();
    assert_ne!(g3_upper, g3);

    for (idx, g) in [&g1, &g2, &g3, &solo].into_iter().enumerate() {
        account
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                 VALUES (?1, '', 'member', ?2)",
                rusqlite::params![g, i64::try_from((idx + 1) * 100).unwrap()],
            )
            .unwrap();
    }
    for (pred, succ, at) in [(&g1, &g2, 200_u64), (&g2, &g3, 300_u64)] {
        account
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: GroupId::new(hex::decode(pred).unwrap()),
                successor_group_id: GroupId::new(hex::decode(succ).unwrap()),
                old_group_epoch: EpochId(4),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(at),
            })
            .unwrap();
    }
    account.stitch_all_pending_reinit_continuity(350).unwrap();

    let mut m1 = chat("g1-m1", "alice", 10, "origin g1");
    m1.group_id_hex = g1.clone();
    m1.source_epoch = Some(1);
    app.record_app_event(&m1).unwrap();

    let mut m2 = chat("g2-m1", "alice", 20, "origin g2");
    m2.group_id_hex = g2.clone();
    m2.source_epoch = Some(1);
    app.record_app_event(&m2).unwrap();

    let mut m3 = chat("g3-m1", "alice", 30, "origin g3");
    m3.group_id_hex = g3.clone();
    m3.source_epoch = Some(1);
    app.record_app_event(&m3).unwrap();

    // Modifier (reaction) lives in `app_events` rather than `message_timeline`.
    let mut r2 = reaction("g2-react", "bob", "g1-m1", 25, "🔥");
    r2.group_id_hex = g2.clone();
    r2.source_epoch = Some(1);
    app.record_app_event(&r2).unwrap();

    let mut ms = chat("solo-m1", "alice", 40, "origin solo");
    ms.group_id_hex = solo.clone();
    ms.source_epoch = Some(1);
    app.record_app_event(&ms).unwrap();

    for lookup_group in [&g1, &g2, &g3, &g3_upper] {
        assert_eq!(
            app.message_origin_group_id_hex(lookup_group, "g1-m1")
                .unwrap()
                .as_deref(),
            Some(g1.as_str())
        );
        assert_eq!(
            app.message_origin_group_id_hex(lookup_group, "g2-m1")
                .unwrap()
                .as_deref(),
            Some(g2.as_str())
        );
        assert_eq!(
            app.message_origin_group_id_hex(lookup_group, "g3-m1")
                .unwrap()
                .as_deref(),
            Some(g3.as_str())
        );
        assert_eq!(
            app.message_origin_group_id_hex(lookup_group, "g2-react")
                .unwrap()
                .as_deref(),
            Some(g2.as_str())
        );
        assert_eq!(
            app.message_origin_group_id_hex(lookup_group, "missing")
                .unwrap(),
            None
        );
    }

    assert_eq!(
        app.message_origin_group_id_hex(&solo.to_ascii_uppercase(), "solo-m1")
            .unwrap()
            .as_deref(),
        Some(solo.as_str())
    );
    assert_eq!(
        app.message_origin_group_id_hex(&solo, "g1-m1").unwrap(),
        None
    );
}
