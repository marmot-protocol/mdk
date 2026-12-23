//! Derived OpenMLS content columns and the filtered convergence listing
//! (mdk#2330).

use super::{
    OPENMLS_CONTENT_APPLICATION, OPENMLS_CONTENT_COMMIT, OPENMLS_CONTENT_NONE,
    OPENMLS_CONTENT_PENDING, OPENMLS_CONTENT_PROPOSAL, OPENMLS_CONTENT_UNCLASSIFIED,
    openmls_content_columns,
};
use crate::SqliteAccountStorage;
use crate::base::test_support::{gid, sample_group};
use cgka_traits::message::{MessageRecord, MessageState, StoredMessagePayload};
use cgka_traits::storage::{MessageStorage, OpenMlsContentFilter};
use cgka_traits::transport::{Timestamp, TransportEnvelope, TransportMessage, TransportSource};
use cgka_traits::types::{EpochId, MessageId};
use rusqlite::params;

const APPLICATION: u8 = 1;
const PROPOSAL: u8 = 2;
const COMMIT: u8 = 3;

/// A framed MLS `PrivateMessage` (RFC 9420 section 6.3). Classification
/// reads only its framing, so the encrypted fields are filler.
fn private_message(epoch: u64, content_type: u8) -> Vec<u8> {
    let mut bytes = vec![0x00, 0x01, 0x00, 0x02];
    bytes.extend([4, 1, 2, 3, 4]);
    bytes.extend(epoch.to_be_bytes());
    bytes.push(content_type);
    bytes.push(0);
    bytes.extend([4, 9, 9, 9, 9]);
    bytes.extend([4, 7, 7, 7, 7]);
    bytes
}

fn transport(id: u8, payload: Vec<u8>) -> TransportMessage {
    TransportMessage {
        id: MessageId::new(vec![id; 4]),
        payload,
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("test".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: vec![1; 32],
        },
    }
}

fn wire_payload(mls: Vec<u8>) -> Vec<u8> {
    StoredMessagePayload::openmls_wire(transport(0, mls))
        .encode()
        .unwrap()
}

fn row(id: u8, epoch: u64, state: MessageState, payload: Vec<u8>) -> MessageRecord {
    MessageRecord {
        id: MessageId::new(vec![id; 4]),
        group_id: gid(1),
        epoch: EpochId(epoch),
        state,
        payload,
        deferred_peel: None,
    }
}

#[test]
fn content_columns_classify_only_framed_protocol_messages() {
    for (content_type, expected) in [
        (APPLICATION, OPENMLS_CONTENT_APPLICATION),
        (PROPOSAL, OPENMLS_CONTENT_PROPOSAL),
        (COMMIT, OPENMLS_CONTENT_COMMIT),
    ] {
        assert_eq!(
            openmls_content_columns(&wire_payload(private_message(7, content_type))),
            (expected, Some(7))
        );
    }
    let raw = StoredMessagePayload::raw_transport(transport(1, private_message(7, COMMIT)))
        .encode()
        .unwrap();
    assert_eq!(openmls_content_columns(&raw), (OPENMLS_CONTENT_NONE, None));
    for unclassified in [
        vec![0xAA, 0xBB],
        wire_payload(vec![0x00, 0x01, 0x00, 0x02, 0xFF]),
        wire_payload(private_message(u64::MAX, APPLICATION)),
    ] {
        assert_eq!(
            openmls_content_columns(&unclassified),
            (OPENMLS_CONTENT_UNCLASSIFIED, None)
        );
    }
}

/// Rows the listing must keep or may leave out, in insertion order.
fn seed_listing_rows(store: &SqliteAccountStorage) -> Vec<(u8, &'static str)> {
    store.put_group(&sample_group(gid(1), 6, 0)).unwrap();
    let raw = StoredMessagePayload::raw_transport(transport(1, vec![1]))
        .encode()
        .unwrap();
    let rows = [
        (
            1,
            1,
            MessageState::Processed,
            private_message(1, APPLICATION),
            "app@1",
        ),
        (
            2,
            2,
            MessageState::Processed,
            private_message(2, COMMIT),
            "commit@2",
        ),
        (
            3,
            2,
            MessageState::Processed,
            private_message(2, APPLICATION),
            "app@2",
        ),
        (
            4,
            3,
            MessageState::Processed,
            private_message(3, PROPOSAL),
            "proposal@3",
        ),
        (
            5,
            3,
            MessageState::Processed,
            private_message(3, APPLICATION),
            "app@3",
        ),
        (
            6,
            1,
            MessageState::Created,
            private_message(1, APPLICATION),
            "fresh app@1",
        ),
        (
            7,
            3,
            MessageState::Created,
            private_message(3, COMMIT),
            "fresh commit@3",
        ),
        (
            8,
            4,
            MessageState::Processed,
            private_message(4, APPLICATION),
            "app@4",
        ),
    ];
    let mut labels = Vec::new();
    for (id, epoch, state, mls, label) in rows {
        store
            .put_message(&row(id, epoch, state, wire_payload(mls)))
            .unwrap();
        labels.push((id, label));
    }
    store
        .put_message(&row(9, 3, MessageState::Sent, raw))
        .unwrap();
    labels.push((9, "own-echo marker"));
    store
        .put_message(&row(10, 2, MessageState::Processed, vec![0xAA]))
        .unwrap();
    labels.push((10, "unreadable"));
    // A row written before migration 0111 that promotion has not reached.
    store
        .put_message(&row(
            11,
            1,
            MessageState::Processed,
            wire_payload(private_message(1, APPLICATION)),
        ))
        .unwrap();
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE cgka_messages SET openmls_content = ?1, openmls_epoch = NULL WHERE id = ?2",
            params![OPENMLS_CONTENT_PENDING, vec![11_u8; 4]],
        )
        .unwrap();
    labels.push((11, "pending app@1"));
    labels
}

fn listed(
    store: &SqliteAccountStorage,
    labels: &[(u8, &'static str)],
    states: &[MessageState],
    at_or_after_epoch: u64,
    filter: OpenMlsContentFilter,
) -> Vec<&'static str> {
    store
        .list_openmls_messages_in_states(&gid(1), states, EpochId(at_or_after_epoch), filter)
        .unwrap()
        .into_iter()
        .map(|record| {
            labels
                .iter()
                .find(|(id, _)| record.id.as_slice() == [*id; 4])
                .unwrap()
                .1
        })
        .collect()
}

const GRAPH_STATES: [MessageState; 4] = [
    MessageState::Sent,
    MessageState::Created,
    MessageState::Processed,
    MessageState::ConvergenceDeferred,
];

#[test]
fn openmls_listing_leaves_out_only_rows_the_filter_excludes() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let labels = seed_listing_rows(&store);

    let graph = |filter| listed(&store, &labels, &GRAPH_STATES, 0, filter);
    assert_eq!(
        graph(OpenMlsContentFilter::Commits),
        ["commit@2", "fresh commit@3", "unreadable", "pending app@1"]
    );
    assert_eq!(
        graph(OpenMlsContentFilter::WithoutProcessedApplicationsThrough(
            EpochId(2)
        )),
        [
            "commit@2",
            "proposal@3",
            "app@3",
            "fresh app@1",
            "fresh commit@3",
            "app@4",
            "unreadable",
            "pending app@1",
        ]
    );
    assert_eq!(
        graph(OpenMlsContentFilter::WithoutProcessedApplications),
        [
            "commit@2",
            "proposal@3",
            "fresh app@1",
            "fresh commit@3",
            "unreadable",
            "pending app@1",
        ]
    );
    // The row epoch floor and the state list still apply.
    assert_eq!(
        listed(
            &store,
            &labels,
            &[MessageState::Processed],
            3,
            OpenMlsContentFilter::WithoutProcessedApplicationsThrough(EpochId(0)),
        ),
        ["proposal@3", "app@3", "app@4"]
    );
    assert!(listed(&store, &labels, &[], 0, OpenMlsContentFilter::Commits).is_empty());
    // Rows with no OpenMLS message, as retained outbound Welcomes are, and
    // the rows only the engine can judge.
    assert_eq!(
        graph(OpenMlsContentFilter::NoOpenMlsMessage),
        ["own-echo marker", "unreadable", "pending app@1"]
    );
    assert_eq!(
        graph(OpenMlsContentFilter::ApplicationsAt(EpochId(3))),
        ["app@3", "unreadable", "pending app@1"]
    );
    assert_eq!(
        graph(OpenMlsContentFilter::ApplicationsAt(EpochId(1))),
        ["app@1", "fresh app@1", "unreadable", "pending app@1"]
    );
    // No classified application holds an epoch beyond SQLite's INTEGER range.
    assert_eq!(
        graph(OpenMlsContentFilter::ApplicationsAt(EpochId(u64::MAX))),
        ["unreadable", "pending app@1"]
    );
    // An epoch bound beyond SQLite's INTEGER range keeps no classified
    // delivered application, as every one of them holds a smaller epoch.
    assert_eq!(
        listed(
            &store,
            &labels,
            &[MessageState::Processed],
            0,
            OpenMlsContentFilter::WithoutProcessedApplicationsThrough(EpochId(u64::MAX)),
        ),
        ["commit@2", "proposal@3", "unreadable", "pending app@1"]
    );
}

/// A failed convergence batch looks for new selection input (mdk#2684) by
/// listing the commits and proposals inside its horizon as they are stored
/// now, so a row rewritten in place counts as much as a new one.
#[test]
fn horizon_listing_returns_commits_and_proposals_in_an_epoch_range() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let mut labels = seed_listing_rows(&store);
    let between = |from, through| OpenMlsContentFilter::CommitsAndProposalsBetween {
        from: EpochId(from),
        through: EpochId(through),
    };

    let horizon = |from, through| listed(&store, &labels, &GRAPH_STATES, 0, between(from, through));
    // Rows the backend cannot classify come back for the caller to judge.
    assert_eq!(
        horizon(0, 9),
        [
            "commit@2",
            "proposal@3",
            "fresh commit@3",
            "unreadable",
            "pending app@1"
        ]
    );
    let epoch_three = [
        "proposal@3",
        "fresh commit@3",
        "unreadable",
        "pending app@1",
    ];
    assert_eq!(horizon(3, 3), epoch_three);
    assert_eq!(horizon(0, 2), ["commit@2", "unreadable", "pending app@1"]);
    // No classified row holds an epoch beyond SQLite's INTEGER range, and a
    // bound beyond it keeps every one below.
    assert_eq!(horizon(u64::MAX, u64::MAX), ["unreadable", "pending app@1"]);
    assert_eq!(horizon(3, u64::MAX), epoch_three);
    // The row epoch floor and the state list still apply.
    assert_eq!(
        listed(&store, &labels, &GRAPH_STATES, 3, between(0, 9)),
        ["proposal@3", "fresh commit@3"]
    );
    assert!(listed(&store, &labels, &[], 0, between(0, 9)).is_empty());

    // A row rewritten in place into a commit is listed, in the order it was
    // first stored.
    let deferred = row(
        12,
        3,
        MessageState::PeelDeferred,
        StoredMessagePayload::raw_transport(transport(12, vec![12]))
            .encode()
            .unwrap(),
    );
    store.put_message(&deferred).unwrap();
    labels.push((12, "peeled commit@3"));
    assert!(!listed(&store, &labels, &GRAPH_STATES, 0, between(3, 3)).contains(&"peeled commit@3"));
    store
        .put_message(&MessageRecord {
            state: MessageState::Created,
            payload: wire_payload(private_message(3, COMMIT)),
            ..deferred
        })
        .unwrap();
    assert_eq!(
        listed(&store, &labels, &GRAPH_STATES, 0, between(3, 3)),
        [
            "proposal@3",
            "fresh commit@3",
            "unreadable",
            "pending app@1",
            "peeled commit@3"
        ]
    );
}

#[test]
fn promotion_derives_content_for_rows_written_before_the_columns() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    store.put_group(&sample_group(gid(1), 0, 0)).unwrap();
    let payload = wire_payload(private_message(5, COMMIT));
    store
        .put_message(&row(1, 5, MessageState::Processed, payload.clone()))
        .unwrap();
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE cgka_messages SET openmls_content = ?1, openmls_epoch = NULL",
            params![OPENMLS_CONTENT_PENDING],
        )
        .unwrap();

    let progress = store.promote_legacy_message_rows(16).unwrap();
    assert_eq!(progress.promoted, 1);
    assert!(!progress.has_more);
    let (content, epoch, stored): (i64, Option<i64>, Vec<u8>) = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT openmls_content, openmls_epoch, payload FROM cgka_messages",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!((content, epoch), (OPENMLS_CONTENT_COMMIT, Some(5)));
    assert_eq!(stored, payload);
    assert_eq!(store.promote_legacy_message_rows(16).unwrap().promoted, 0);
}

#[test]
fn load_group_hydration_messages_uses_filtered_queries_and_tracks_deferred_peels() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let labels = seed_listing_rows(&store);
    let label_for = |id: &MessageId| -> &'static str {
        let byte = id.as_slice()[0];
        labels
            .iter()
            .find(|(b, _)| *b == byte)
            .map(|(_, label)| *label)
            .unwrap_or("extra")
    };

    // Clean horizon [2, 3] with no PeelDeferred rows: returns only Sent/Processed
    // commits/proposals in [2, 3] (plus unreadable), plus pending Created/Retryable
    // rows from Epoch 0, in global insertion (arrival) order, excluding Processed/Sent
    // applications and Welcomes.
    let loaded = store
        .load_group_hydration_messages(&gid(1), EpochId(2), EpochId(3))
        .unwrap();
    assert!(!loaded.has_deferred_peels);
    let got: Vec<&'static str> = loaded.records.iter().map(|r| label_for(&r.id)).collect();
    assert_eq!(
        got,
        vec![
            "commit@2",
            "proposal@3",
            "fresh app@1",
            "fresh commit@3",
            "unreadable",
        ],
        "SQLite hydration read must preserve global insertion (arrival) order across settled and pending states"
    );

    // Adding a Sent application row at epoch 3 and a PeelDeferred row at epoch 0:
    // the Sent application is still excluded, while has_deferred_peels flips true.
    store
        .put_message(&row(
            20,
            3,
            MessageState::Sent,
            wire_payload(private_message(3, APPLICATION)),
        ))
        .unwrap();
    store
        .put_message(&row(
            21,
            0,
            MessageState::PeelDeferred,
            StoredMessagePayload::raw_transport(transport(21, vec![21]))
                .encode()
                .unwrap(),
        ))
        .unwrap();
    let after_peel = store
        .load_group_hydration_messages(&gid(1), EpochId(2), EpochId(3))
        .unwrap();
    assert!(after_peel.has_deferred_peels);
    assert!(
        after_peel.records.iter().all(|r| {
            r.id != crate::base::test_support::mid(20) && r.id != crate::base::test_support::mid(21)
        }),
        "Sent application and PeelDeferred rows must stay out of hydration records"
    );
    let after_peel_labels: Vec<&'static str> = after_peel
        .records
        .iter()
        .map(|r| label_for(&r.id))
        .collect();
    assert_eq!(after_peel_labels, got);

    // Two-connection snapshot consistency: call `load_group_hydration_messages`
    // directly (with NO outer snapshot) and have `writer` commit state
    // transitions (`Created` -> `Processed` on the proposal, `PeelDeferred` ->
    // `Created` on the deferred peel) as soon as the first statement executes.
    // Because `load_group_hydration_messages` holds its own read transaction,
    // the second `PeelDeferred` probe stays pinned to the same pre-transition
    // snapshot so neither the proposal nor the deferred peel is dropped or
    // duplicated across `records` and `has_deferred_peels`.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("hydration-snapshot.sqlite");
    let key = crate::SqlCipherKey::raw([0x55; 32]);
    let reader = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let writer = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    reader.put_group(&sample_group(gid(1), 3, 0)).unwrap();
    let proposal_id = crate::base::test_support::mid(30);
    let peel_id = crate::base::test_support::mid(31);
    reader
        .put_message(&row(
            30,
            3,
            MessageState::Created,
            wire_payload(private_message(3, PROPOSAL)),
        ))
        .unwrap();
    reader
        .put_message(&row(
            31,
            3,
            MessageState::PeelDeferred,
            StoredMessagePayload::raw_transport(transport(31, vec![31]))
                .encode()
                .unwrap(),
        ))
        .unwrap();

    let writer_for_hook = writer.clone();
    let proposal_for_hook = proposal_id.clone();
    let peel_for_hook = peel_id.clone();
    let transitioned = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let transitioned_hook = std::sync::Arc::clone(&transitioned);
    {
        let mut conn = reader.lock().unwrap();
        conn.trace_v2(
            rusqlite::trace::TraceEventCodes::SQLITE_TRACE_PROFILE,
            Some(move |event: rusqlite::trace::TraceEvent<'_>| {
                if let rusqlite::trace::TraceEvent::Profile(stmt, _) = event
                    && stmt.sql().contains("UNION ALL")
                    && !transitioned_hook.swap(true, std::sync::atomic::Ordering::SeqCst)
                {
                    writer_for_hook
                        .update_message_state(&proposal_for_hook, MessageState::Processed)
                        .unwrap();
                    writer_for_hook
                        .update_message_state(&peel_for_hook, MessageState::Created)
                        .unwrap();
                }
            }),
        )
        .unwrap();
    }
    let raced = reader
        .load_group_hydration_messages(&gid(1), EpochId(2), EpochId(3))
        .unwrap();
    reader
        .lock()
        .unwrap()
        .trace_v2(
            rusqlite::trace::TraceEventCodes::empty(),
            None::<fn(rusqlite::trace::TraceEvent<'_>)>,
        )
        .unwrap();
    assert!(
        transitioned.load(std::sync::atomic::Ordering::SeqCst),
        "writer hook must have fired between the record query and PeelDeferred probe"
    );
    assert!(
        raced.has_deferred_peels,
        "snapshot must keep PeelDeferred visible until the hydration read completes"
    );
    assert_eq!(
        raced.records.iter().filter(|r| r.id == proposal_id).count(),
        1
    );
    assert_eq!(
        raced
            .records
            .iter()
            .find(|r| r.id == proposal_id)
            .unwrap()
            .state,
        MessageState::Created
    );

    let post_transition = reader
        .load_group_hydration_messages(&gid(1), EpochId(2), EpochId(3))
        .unwrap();
    assert!(!post_transition.has_deferred_peels);
    assert_eq!(
        post_transition
            .records
            .iter()
            .filter(|r| r.id == proposal_id)
            .count(),
        1
    );
    assert_eq!(
        post_transition
            .records
            .iter()
            .find(|r| r.id == proposal_id)
            .unwrap()
            .state,
        MessageState::Processed
    );
}

/// Startup loads every group on one connection. Setting a flag pragma such as
/// `query_only` expires all of its compiled statements, so a load that did so
/// would recompile every cached query once per group (mdk#4849).
#[test]
fn load_group_hydration_messages_keeps_cached_statements_compiled() {
    use rusqlite::StatementStatus::{RePrepare, Run};

    let store = SqliteAccountStorage::in_memory().unwrap();
    let run_cached_query = || {
        let conn = store.lock().unwrap();
        let mut stmt = conn
            .prepare_cached("SELECT count(*) FROM cgka_messages")
            .unwrap();
        stmt.query_row([], |row| row.get::<_, i64>(0)).unwrap();
        (stmt.get_status(Run), stmt.get_status(RePrepare))
    };
    assert_eq!(run_cached_query(), (1, 0));
    for group in 1..=3 {
        store
            .load_group_hydration_messages(&gid(group), EpochId(2), EpochId(3))
            .unwrap();
        run_cached_query();
    }
    assert_eq!(
        run_cached_query(),
        (5, 0),
        "(runs, recompiles) of one cached statement across three group loads"
    );
}

#[test]
fn load_group_hydration_messages_skips_same_epoch_settled_applications() {
    use crate::base::query_work_test_support::{QUERY_MEASUREMENT, measure};

    let _guard = QUERY_MEASUREMENT.lock().unwrap();
    let store = SqliteAccountStorage::in_memory().unwrap();
    store.put_group(&sample_group(gid(1), 3, 0)).unwrap();

    let commit_id = MessageId::new(vec![1; 8]);
    let proposal_id = MessageId::new(vec![2; 8]);
    let pending_app_id = MessageId::new(vec![3; 8]);
    for (id, epoch, state, payload) in [
        (
            commit_id.clone(),
            2,
            MessageState::Processed,
            wire_payload(private_message(2, COMMIT)),
        ),
        (
            proposal_id.clone(),
            3,
            MessageState::Processed,
            wire_payload(private_message(3, PROPOSAL)),
        ),
        (
            pending_app_id.clone(),
            1,
            MessageState::Created,
            wire_payload(private_message(1, APPLICATION)),
        ),
    ] {
        store
            .put_message(&MessageRecord {
                id,
                group_id: gid(1),
                epoch: EpochId(epoch),
                state,
                payload,
                deferred_peel: None,
            })
            .unwrap();
    }

    let (baseline, baseline_steps) = measure(&store, || {
        store
            .load_group_hydration_messages(&gid(1), EpochId(2), EpochId(3))
            .unwrap()
    });
    let expected_ids = vec![commit_id, proposal_id, pending_app_id];
    assert_eq!(
        baseline
            .records
            .iter()
            .map(|r| r.id.clone())
            .collect::<Vec<_>>(),
        expected_ids
    );

    // Seed 2,000 `Processed` and 2,000 `Sent` same-epoch application rows.
    let app_payload = wire_payload(private_message(3, APPLICATION));
    {
        let conn = store.lock().unwrap();
        conn.execute_batch("BEGIN IMMEDIATE").unwrap();
        let mut stmt = conn
            .prepare(
                "INSERT INTO cgka_messages (
                     id, group_id, epoch, state, storage_format, payload, openmls_content, openmls_epoch
                 ) VALUES (?1, ?2, ?3, ?4, 2, ?5, ?6, ?7)",
            )
            .unwrap();
        let processed = super::message_state_to_i64(MessageState::Processed);
        let sent = super::message_state_to_i64(MessageState::Sent);
        for index in 0u32..4_000 {
            let mut id_bytes = vec![0xAA; 4];
            id_bytes.extend_from_slice(&index.to_be_bytes());
            let state = if index < 2_000 { processed } else { sent };
            stmt.execute(params![
                id_bytes,
                gid(1).as_slice(),
                3i64,
                state,
                &app_payload,
                OPENMLS_CONTENT_APPLICATION,
                3i64
            ])
            .unwrap();
        }
        drop(stmt);
        conn.execute_batch("COMMIT").unwrap();
    }

    // Confirm the query plan stays on the covering OpenMLS index rather than
    // scanning `idx_cgka_messages_group_state_epoch`.
    {
        let (sql, filter_epochs) = super::hydration_messages_sql(EpochId(2), EpochId(3));
        let mut bound = vec![
            rusqlite::types::Value::Blob(gid(1).as_slice().to_vec()),
            rusqlite::types::Value::Integer(2),
        ];
        bound.extend(
            filter_epochs
                .into_iter()
                .map(rusqlite::types::Value::Integer),
        );
        let conn = store.lock().unwrap();
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let plan: Vec<String> = stmt
            .query_map(rusqlite::params_from_iter(bound), |r| r.get::<_, String>(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let joined = plan.join("\n");
        assert!(
            joined.contains("USING COVERING INDEX idx_cgka_messages_group_state_openmls"),
            "expected covering OpenMLS index in plan:\n{joined}"
        );
        assert!(
            !joined.contains("idx_cgka_messages_group_state_epoch"),
            "hydration query must not fall back to state+epoch scan:\n{joined}"
        );
    }

    let (with_apps, with_apps_steps) = measure(&store, || {
        store
            .load_group_hydration_messages(&gid(1), EpochId(2), EpochId(3))
            .unwrap()
    });
    assert_eq!(
        with_apps
            .records
            .iter()
            .map(|r| r.id.clone())
            .collect::<Vec<_>>(),
        expected_ids
    );
    assert!(!with_apps.has_deferred_peels);
    assert!(
        with_apps_steps < 1_000,
        "hydration scanned settled same-epoch applications: baseline={baseline_steps}, with_4000_apps={with_apps_steps}"
    );
}
