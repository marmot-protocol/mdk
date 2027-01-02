use super::test_support::{assert_integrity, rows, scalar_i64, table_columns};
use crate::SqliteAccountStorage;
use crate::app::encrypted_media_secrets::retire_unreferenced_encrypted_media_secret_epochs_tx;
use crate::base::query_work_test_support::{QUERY_MEASUREMENT, measure, measured};
use cgka_traits::message::MessageState;
use cgka_traits::storage::{MessageStorage, OpenMlsContentFilter};
use cgka_traits::types::{EpochId, GroupId};
use std::collections::BTreeSet;

const GRAPH_STATES: [MessageState; 5] = [
    MessageState::Sent,
    MessageState::Created,
    MessageState::Retryable,
    MessageState::ConvergenceDeferred,
    MessageState::Processed,
];

fn seed_fixture_numbers(conn: &rusqlite::Connection, count: i64) {
    conn.execute_batch("CREATE TEMP TABLE fixture_numbers(x INTEGER PRIMARY KEY);")
        .unwrap();
    conn.execute(
        "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x < ?1)
         INSERT INTO fixture_numbers SELECT x FROM n",
        [count],
    )
    .unwrap();
}

fn seed_query_history(conn: &rusqlite::Connection, count: i64) {
    conn.execute_batch(
        "CREATE TEMP TABLE fixture_numbers(x INTEGER PRIMARY KEY);
         INSERT INTO cgka_groups(id, epoch, record) VALUES (x'aa', 1, x'00');",
    )
    .unwrap();
    conn.execute(
        "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x < ?1)
         INSERT INTO fixture_numbers SELECT x FROM n",
        [count],
    )
    .unwrap();
    conn.execute_batch(
        "INSERT INTO cgka_messages(id, group_id, epoch, state, storage_format, payload)
         SELECT CAST(printf('%032x', x) AS BLOB), x'aa', x, 2, 2, x'00'
         FROM fixture_numbers;
         INSERT INTO app_events(group_id_hex, message_id_hex, direction, sender,
             plaintext, kind, tags_json, recorded_at, received_at)
         SELECT 'aa', printf('%064x', x), 'received', 'sender', 'text', 9, '[]', x, x
         FROM fixture_numbers;
         UPDATE app_events SET origin_commit_id = (
             SELECT lower(hex(id)) FROM cgka_messages WHERE insert_order = 1
         ), invalidated = 1, invalidation_reason = 'SupersededByBranchSelection'
         WHERE insert_order IN (1, 2);
         UPDATE cgka_messages SET state = 7 WHERE insert_order = 3;
         UPDATE app_events SET origin_commit_id = (
             SELECT lower(hex(id)) FROM cgka_messages WHERE insert_order = 3
         ) WHERE insert_order IN (3, 4);
         INSERT INTO encrypted_media_epoch_secrets(group_id_hex, component_id,
             source_epoch, secret, created_at_unix_seconds, retention_managed)
         SELECT 'aa', 1, x, x'1234', 0, 1 FROM fixture_numbers;
         INSERT INTO cgka_disband_tombstones(group_id, record)
         SELECT CAST(printf('%032x', x) AS BLOB), x'00' FROM fixture_numbers;
         INSERT INTO account_groups(group_id_hex, endpoint, updated_at)
         SELECT printf('%032x', x), 'fixture', 0 FROM fixture_numbers WHERE x <= 32;
         INSERT INTO chat_list_rows(group_id_hex, updated_at, unread_count)
         SELECT group_id_hex, 0, 1 FROM account_groups;
         DROP TABLE fixture_numbers;",
    )
    .unwrap();
}

/// Convergence listings over a group whose history is delivered
/// applications read none of it (mdk#2330): they return only the fixture's
/// one parked application, and their VM work stays flat as the history grows
/// sixteenfold.
#[test]
fn convergence_listing_query_work() {
    const WORKING_STATES: [MessageState; 3] = [
        MessageState::Created,
        MessageState::Retryable,
        MessageState::ConvergenceDeferred,
    ];
    let _measurement = QUERY_MEASUREMENT.lock().unwrap();
    let group = GroupId::new(vec![0xaa]);
    let mut previous = None;
    for count in [256, 4_096] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        seed_query_history(&store.lock().unwrap(), count);
        store
            .lock()
            .unwrap()
            .execute_batch("UPDATE cgka_messages SET openmls_content = 3, openmls_epoch = epoch;")
            .unwrap();
        let tip = EpochId(u64::try_from(count).unwrap());

        let mut steps = Vec::new();
        for filter in [
            OpenMlsContentFilter::Commits,
            OpenMlsContentFilter::WithoutProcessedApplications,
            OpenMlsContentFilter::WithoutProcessedApplicationsThrough(tip),
            OpenMlsContentFilter::ApplicationsAt(EpochId(0)),
        ] {
            let (rows, work) = measure(&store, || {
                store
                    .list_openmls_messages_in_states(&group, &GRAPH_STATES, EpochId(0), filter)
                    .unwrap()
            });
            let expected = usize::from(matches!(
                filter,
                OpenMlsContentFilter::WithoutProcessedApplications
                    | OpenMlsContentFilter::WithoutProcessedApplicationsThrough(_)
            ));
            assert_eq!(rows.len(), expected, "{filter:?} read delivered history");
            steps.push(work);
        }
        let (rows, work) = measure(&store, || {
            store
                .list_messages_in_states(&group, &WORKING_STATES, EpochId(0))
                .unwrap()
        });
        assert_eq!(rows.len(), 1);
        steps.push(work);
        let mut visited = 0;
        let (_, work) = measure(&store, || {
            store
                .visit_messages_in_states(&group, &WORKING_STATES, EpochId(0), &mut |_| {
                    visited += 1;
                    true
                })
                .unwrap()
        });
        assert_eq!(visited, 1);
        steps.push(work);
        let (rows, work) = measure(&store, || {
            store.list_deferred_message_metadata(&group).unwrap()
        });
        assert!(rows.is_empty());
        steps.push(work);

        assert!(steps.iter().all(|work| *work < 500), "{steps:?}");
        if let Some(previous) = previous.replace(steps.clone()) {
            assert_eq!(steps, previous, "listing work must not grow with history");
        }
    }
}

/// A failed convergence batch checks for new selection input on every load
/// by listing the commits and proposals inside its horizon (mdk#2684). The
/// group's older commits and its applications are never read: the check
/// returns only the horizon's commits, and its VM work stays flat as both
/// grow sixteenfold.
#[test]
fn horizon_listing_query_work() {
    let _measurement = QUERY_MEASUREMENT.lock().unwrap();
    let group = GroupId::new(vec![0xaa]);
    let mut previous = None;
    for count in [256, 4_096] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        seed_query_history(&store.lock().unwrap(), count);
        // Every other row is a commit, the rest applications.
        store
            .lock()
            .unwrap()
            .execute_batch(
                "UPDATE cgka_messages SET openmls_epoch = epoch,
                     openmls_content = CASE WHEN insert_order % 2 = 0 THEN 1 ELSE 3 END",
            )
            .unwrap();
        let from = u64::try_from(count - 4).unwrap();
        let through = u64::try_from(count).unwrap();

        let (rows, work) = measure(&store, || {
            store
                .list_openmls_messages_in_states(
                    &group,
                    &GRAPH_STATES,
                    EpochId(from),
                    OpenMlsContentFilter::CommitsAndProposalsBetween {
                        from: EpochId(from),
                        through: EpochId(through),
                    },
                )
                .unwrap()
        });
        let epochs: Vec<_> = rows.iter().map(|record| record.epoch.0).collect();
        assert_eq!(epochs, [from, from + 2, through]);
        assert!(work < 500, "{work}");
        if let Some(previous) = previous.replace(work) {
            assert_eq!(work, previous, "horizon work must not grow with history");
        }
    }
}

#[test]
fn maintenance_query_work() {
    let _measurement = QUERY_MEASUREMENT.lock().unwrap();
    for count in [256, 4_096] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        seed_query_history(&store.lock().unwrap(), count);
        // Rows a current writer stored carry their derived OpenMLS content
        // (`x'00'` classifies as unclassified); nothing is left to promote.
        store
            .lock()
            .unwrap()
            .execute_batch("UPDATE cgka_messages SET openmls_content = 4;")
            .unwrap();

        let promotion = measured(&store, "legacy promotion", 64, || {
            store.promote_legacy_message_rows(16).unwrap()
        });
        assert_eq!(promotion.promoted, 0);
        assert!(!promotion.has_more);

        let pending = measured(&store, "terminal pending sends", 64, || {
            app.invalidate_pending_sent_app_events_for_group("aa", "terminal")
                .unwrap()
        });
        assert!(pending.is_none());

        let unread = measured(&store, "unread disband checks", 1_600, || {
            app.account_unread_total().unwrap()
        });
        assert_eq!(unread.unread_count, 32);

        let branches = measured(&store, "branch reconciliation", 256, || {
            app.diverged_branch_selection_withdrawals().unwrap()
        });
        assert_eq!(branches.to_revive, [hex::encode(format!("{:032x}", 1))]);
        assert_eq!(branches.to_withdraw, [hex::encode(format!("{:032x}", 3))]);

        // Seed one provisionally withdrawn parked sent row and one out-of-window
        // revived sent row so the query-work check proves real indexed lookups
        // stay O(1) as history grows from 256 to 4,096 rows.
        let parked_sent_id = cgka_traits::types::MessageId::new(vec![0xee; 32]);
        let parked_sent_hex = hex::encode(parked_sent_id.as_slice());
        let parked_wire = cgka_traits::transport::TransportMessage {
            id: parked_sent_id.clone(),
            payload: vec![1, 2, 3, 4],
            timestamp: cgka_traits::transport::Timestamp(1),
            causal_deps: Vec::new(),
            source: cgka_traits::transport::TransportSource("fixture".into()),
            envelope: cgka_traits::transport::TransportEnvelope::GroupMessage {
                transport_group_id: vec![0xaa],
            },
        };
        let mut parked_payload =
            cgka_traits::message::StoredMessagePayload::signed_openmls_application_wire(
                parked_wire.clone(),
                parked_wire,
                cgka_traits::message::OwnApplicationConvergenceStamp {
                    sender: cgka_traits::types::MemberId::new(vec![0x11; 32]),
                    source_epoch_authenticator: "22".repeat(32),
                },
            );
        parked_payload.set_own_application_provisional_withdrawal(true);
        let parked_payload_bytes = parked_payload.encode().unwrap();
        let revived_sent_hex = hex::encode(format!("{:032x}", 2));
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO cgka_messages(id, group_id, epoch, state, storage_format, payload)
                 VALUES (?1, x'aa', 1, 7, 2, ?2)",
                rusqlite::params![parked_sent_id.as_slice(), parked_payload_bytes],
            )
            .unwrap();
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO app_events(group_id_hex, message_id_hex, source_message_id_hex,
                     direction, sender, plaintext, kind, tags_json, recorded_at, received_at,
                     invalidated, invalidation_reason)
                 VALUES
                     ('aa', 'parked-sent-row', ?1, 'sent', 'alice', 'parked', 9, '[]', 1, 1, 0, NULL),
                     ('aa', 'revived-sent-row', ?2, 'sent', 'alice', 'revived', 9, '[]', 1, 1, 1, 'LosingBranch')",
                rusqlite::params![parked_sent_hex, revived_sent_hex],
            )
            .unwrap();

        let sent_branches = measured(&store, "sent app branch reconciliation", 256, || {
            app.diverged_sent_app_withdrawals().unwrap()
        });
        assert_eq!(sent_branches.to_withdraw, vec![parked_sent_hex]);
        assert_eq!(sent_branches.to_revive_groups, vec!["aa".to_owned()]);

        let retired = measured(&store, "media epoch retirement", 160, || {
            let mut conn = store.lock().unwrap();
            let tx = conn.transaction().unwrap();
            let count = retire_unreferenced_encrypted_media_secret_epochs_tx(
                &tx,
                "aa",
                &BTreeSet::from([count]),
            )
            .unwrap();
            tx.commit().unwrap();
            count
        });
        assert_eq!(retired, 1);

        // A matching opaque id still excludes its chat, including uppercase hex.
        store
            .lock()
            .unwrap()
            .execute_batch(
                "INSERT INTO cgka_disband_tombstones VALUES (x'abcd', x'00');
             INSERT INTO account_groups(group_id_hex, endpoint, updated_at)
             VALUES ('ABCD', 'fixture', 0);
             INSERT INTO chat_list_rows(group_id_hex, updated_at, unread_count)
             VALUES ('ABCD', 0, 5);",
            )
            .unwrap();
        assert_eq!(app.account_unread_total().unwrap().unread_count, 32);
    }
}

fn seed_replay_history(store: &SqliteAccountStorage, count: i64, now: i64) {
    let group = openmls::group::GroupId::from_slice(&[0xaa]);
    let group_key = serde_json::to_vec(&group).unwrap();
    let conn = store.lock().unwrap();
    seed_fixture_numbers(&conn, count);
    conn.execute_batch(
        "INSERT INTO cgka_groups(id, epoch, record) VALUES (x'cc', 1, x'00'), (x'dd', 1, x'00');
         INSERT INTO cgka_messages(id, group_id, epoch, state, storage_format, payload)
         SELECT CAST('c' || printf('%032x', x) AS BLOB), x'cc', x, 2, 2, x'00' FROM fixture_numbers;
         INSERT INTO cgka_messages(id, group_id, epoch, state, storage_format, payload)
         SELECT CAST('d' || printf('%032x', x) AS BLOB), x'dd', x, 2, 2, x'00' FROM fixture_numbers;
         INSERT INTO app_events(group_id_hex, message_id_hex, direction, sender,
             plaintext, kind, tags_json, recorded_at, received_at)
         SELECT CASE WHEN x%2 = 0 THEN 'aa' ELSE 'bb' END, printf('%064x', x),
             'received', 'sender', 'text', 9, '[]', x, x FROM fixture_numbers;",
    )
    .unwrap();
    // Frozen storage labels: cached epoch keys must survive proposal cleanup.
    conn.execute(
        "INSERT INTO openmls_values(provider_version, label, storage_key, group_key, value)
         SELECT ?1, CAST('EpochKeyPairs' AS BLOB), CAST(printf('%032x', x) AS BLOB), ?2, x'00'
         FROM fixture_numbers",
        rusqlite::params![openmls_traits::storage::CURRENT_VERSION, group_key],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO openmls_values(provider_version, label, storage_key, value)
         SELECT ?1, CAST('KeyPackage' AS BLOB), CAST('kp' || x AS BLOB), x'00'
         FROM fixture_numbers WHERE x <= 4",
        [openmls_traits::storage::CURRENT_VERSION],
    )
    .unwrap();
    for (label, key) in [
        (b"QueuedProposal".as_slice(), b"queue".as_slice()),
        (b"ProposalQueueRefs".as_slice(), b"refs".as_slice()),
    ] {
        conn.execute(
            "INSERT INTO openmls_values(provider_version, label, storage_key, group_key, value)
             VALUES (?1, ?2, ?3, ?4, x'00')",
            rusqlite::params![
                openmls_traits::storage::CURRENT_VERSION,
                label,
                key,
                group_key
            ],
        )
        .unwrap();
    }
    conn.execute(
        "INSERT INTO transport_reconciliation_items(route_kind, route_id, event_id, created_at)
         SELECT 0, x'', CAST(printf('%032x', x) AS BLOB), ?1 FROM fixture_numbers",
        [now],
    )
    .unwrap();
    conn.execute_batch("DROP TABLE fixture_numbers;").unwrap();
}

#[test]
fn replay_query_work() {
    use cgka_traits::storage::KeyPackageBundleStorage;
    use openmls_traits::storage::StorageProvider;

    let _measurement = QUERY_MEASUREMENT.lock().unwrap();
    let mut recent_message_steps = None;
    for count in [256, 4_096] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let now = crate::unix_now_seconds();
        seed_replay_history(&store, count, i64::try_from(now).unwrap());

        // Keep the existing page budget even with source-authority columns,
        // and independently pin that growing history adds no VM work.
        let (messages, steps) = measure(&store, || {
            store
                .app_storage()
                .app_messages(crate::StoredAppMessageQuery {
                    group_id_hex: None,
                    kinds: None,
                    limit: Some(16),
                })
                .unwrap()
        });
        assert!(steps < 1_000, "account recent messages: {steps} >= 1000");
        if let Some(previous) = recent_message_steps.replace(steps) {
            assert_eq!(
                steps, previous,
                "recent-page VM work must not grow with history"
            );
        }
        assert_eq!(
            messages
                .iter()
                .map(|row| row.recorded_at)
                .collect::<Vec<_>>(),
            ((count - 15) as u64..=count as u64).collect::<Vec<_>>()
        );

        let packages = measured(&store, "key package enumeration", 50, || {
            store
                .stored_key_package_bundles::<openmls::prelude::KeyPackageBundle>()
                .unwrap()
        });
        assert_eq!(packages.len(), 4);
        assert!(packages.iter().all(|package| package.bundle.is_none()));

        // Each deleted row also runs its group-write, KeyPackage-write, and
        // OpenMLS write-epoch triggers (mdk#3273).
        measured(&store, "proposal queue cleanup", 260, || {
            store.openmls.clear_proposal_queue::<openmls::group::GroupId,
                openmls::ciphersuite::hash_ref::ProposalRef>(&openmls::group::GroupId::from_slice(&[0xaa])).unwrap();
        });
        let remaining = scalar_i64(
            &store.lock().unwrap(),
            "SELECT count(*) FROM openmls_values",
        );
        assert_eq!(remaining, count + 4);

        // Writing the deletion frontier also runs the once-per-transaction
        // `app_chat_list_write_epoch` TEMP trigger (mdk#4517).
        measured(&store, "local deletion frontier", 520, || {
            store.delete_local_group_data("cc").unwrap();
        });
        let frontier = scalar_i64(
            &store.lock().unwrap(),
            "SELECT message_insert_order FROM local_group_deletion_frontiers
             WHERE group_id_hex = 'cc'",
        );
        assert_eq!(frontier, count);

        // Adding a frontier index must not turn an epoch-range read into a history scan.
        let messages = measured(&store, "epoch filtered messages", 50, || {
            store
                .list_messages(
                    &cgka_traits::GroupId::new(vec![0xcc]),
                    cgka_traits::EpochId(count as u64),
                )
                .unwrap()
        });
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].epoch.0, count as u64);

        measured(&store, "duplicate reconciliation", 120, || {
            store
                .app_storage()
                .record_reconciliation_items(std::iter::once((
                    &crate::TransportReconciliationRoute::Inbox,
                    &crate::TransportReconciliationItem {
                        event_id: format!("{count:032x}").into_bytes().try_into().unwrap(),
                        created_at: now,
                    },
                )))
                .unwrap();
        });
        let retained = scalar_i64(
            &store.lock().unwrap(),
            "SELECT count(*) FROM transport_reconciliation_items",
        );
        assert_eq!(retained, count);
    }
}

#[test]
fn openmls_index_scope() {
    use cgka_traits::storage::KeyPackageBundleStorage;
    use openmls_traits::storage::StorageProvider;

    let store = SqliteAccountStorage::in_memory().unwrap();
    seed_replay_history(&store, 16, 0);
    {
        let conn = store.lock().unwrap();
        conn.execute_batch(
            "INSERT INTO openmls_values
             SELECT provider_version + 1, label, storage_key, group_key, value
             FROM openmls_values;
             INSERT INTO openmls_values
             SELECT provider_version, label, storage_key || 'other', x'ff', value
             FROM openmls_values WHERE label = CAST('QueuedProposal' AS BLOB);",
        )
        .unwrap();
    }
    assert_eq!(
        store
            .stored_key_package_bundles::<openmls::prelude::KeyPackageBundle>()
            .unwrap()
            .len(),
        4
    );
    store.openmls.clear_proposal_queue::<openmls::group::GroupId,
        openmls::ciphersuite::hash_ref::ProposalRef>(
            &openmls::group::GroupId::from_slice(&[0xaa])).unwrap();
    let remaining = scalar_i64(
        &store.lock().unwrap(),
        "SELECT count(*) FROM openmls_values WHERE label = CAST('QueuedProposal' AS BLOB)",
    );
    assert_eq!(remaining, 3);
}

#[test]
fn query_indexes_upgrade() {
    let mut conn = rusqlite::Connection::open_in_memory().unwrap();
    super::run(&mut conn, &super::MIGRATIONS[..62]).unwrap();
    seed_query_history(&conn, 256);
    conn.execute_batch("INSERT INTO openmls_values VALUES (1, x'01', x'02', x'03', x'04');")
        .unwrap();
    // Keep comparing every pre-upgrade column, even when later migrations add new ones;
    // 0243 moves the chat-list activity anchors to `chat_activity_anchors`.
    let tables: Vec<_> = [
        "cgka_messages",
        "app_events",
        "encrypted_media_epoch_secrets",
        "cgka_disband_tombstones",
        "account_groups",
        "chat_list_rows",
        "openmls_values",
    ]
    .into_iter()
    .map(|table| {
        let columns = table_columns(&conn, table)
            .into_iter()
            .filter(|column| {
                !(table == "chat_list_rows"
                    && matches!(
                        column.as_str(),
                        "retained_activity_sort_at" | "accepted_activity_insert_order"
                    ))
            })
            .collect::<Vec<_>>();
        (table, columns.join(", "))
    })
    .collect();
    let contents = |conn: &rusqlite::Connection| {
        tables
            .iter()
            .flat_map(|(table, columns)| {
                rows(
                    conn,
                    &format!("SELECT {columns} FROM {table} ORDER BY rowid"),
                )
            })
            .collect::<Vec<_>>()
    };
    let before = contents(&conn);
    super::run_all(&mut conn).unwrap();
    super::run_all(&mut conn).unwrap();
    let tx = conn.transaction().unwrap();
    super::migration_0063_query_indexes::apply(&tx).unwrap();
    tx.execute_batch("DROP INDEX idx_openmls_values_group;")
        .unwrap();
    super::migration_0063_query_indexes::apply(&tx).unwrap();
    tx.commit().unwrap();
    assert_eq!(contents(&conn), before);
    assert_integrity(&conn);
}

#[test]
fn branch_origin_hex_matching() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    seed_query_history(&store.lock().unwrap(), 256);
    store
        .lock()
        .unwrap()
        .execute_batch(
            "INSERT INTO cgka_messages(id, group_id, epoch, state, storage_format, payload)
         VALUES (x'abcd', x'aa', 1, 7, 2, x'00');
         UPDATE app_events SET origin_commit_id = 'ABCD' WHERE insert_order = 5;
         UPDATE app_events SET origin_commit_id = 'abcd!' WHERE insert_order = 6;
         UPDATE app_events SET origin_commit_id = '' WHERE insert_order = 7;
         UPDATE app_events SET origin_commit_id = 'abc' WHERE insert_order = 8;",
        )
        .unwrap();
    let branches = store
        .app_storage()
        .diverged_branch_selection_withdrawals()
        .unwrap();
    assert_eq!(branches.to_withdraw, [hex::encode(format!("{:032x}", 3))]);
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE app_events SET origin_commit_id = 'abcd' WHERE insert_order = 5",
            [],
        )
        .unwrap();
    let branches = store
        .app_storage()
        .diverged_branch_selection_withdrawals()
        .unwrap();
    assert_eq!(
        branches.to_withdraw,
        [hex::encode(format!("{:032x}", 3)), "abcd".to_owned()]
    );
}

#[test]
fn media_reference_query_work() {
    use crate::app::encrypted_media_secrets::replace_encrypted_media_secret_references_for_parts_tx;
    use cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT;

    let _measurement = QUERY_MEASUREMENT.lock().unwrap();
    for count in [256, 4_096] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        seed_query_history(&store.lock().unwrap(), count);
        store
            .lock()
            .unwrap()
            .execute_batch(
                "UPDATE encrypted_media_epoch_secrets SET retention_managed = 0;
                 INSERT INTO encrypted_media_epoch_secrets
                 SELECT group_id_hex, 2, source_epoch, secret, 0, 0
                 FROM encrypted_media_epoch_secrets;
                 INSERT INTO encrypted_media_epoch_secrets
                 SELECT 'bb', component_id, source_epoch, secret, 0, 0
                 FROM encrypted_media_epoch_secrets;",
            )
            .unwrap();
        let tags = vec![
            vec!["imeta".to_owned(), "v encrypted-media-v1".to_owned()],
            vec!["imeta".to_owned(), "v encrypted-media-v2".to_owned()],
        ];
        let message = format!("{count:064x}");
        for label in ["first reference", "replayed reference"] {
            measured(&store, &format!("{label} rows={count}"), 350, || {
                let mut conn = store.lock().unwrap();
                let before = conn.total_changes();
                let tx = conn.transaction().unwrap();
                replace_encrypted_media_secret_references_for_parts_tx(
                    &tx,
                    "aa",
                    &message,
                    MARMOT_APP_EVENT_KIND_CHAT,
                    Some(count as u64),
                    &tags,
                )
                .unwrap();
                tx.commit().unwrap();
                // Two references plus first retention, or reference replacement only.
                assert_eq!(conn.total_changes() - before, 4);
            });
            let conn = store.lock().unwrap();
            let retained = scalar_i64(
                &conn,
                "SELECT count(*) FROM encrypted_media_epoch_secrets WHERE retention_managed = 1",
            );
            assert_eq!(retained, 2);
            let references = scalar_i64(
                &conn,
                "SELECT count(*) FROM encrypted_media_epoch_secret_references",
            );
            assert_eq!(references, 2);
        }
    }
}

#[test]
fn retention_indexes_upgrade() {
    let mut conn = rusqlite::Connection::open_in_memory().unwrap();
    super::run(&mut conn, &super::MIGRATIONS[..63]).unwrap();
    seed_query_history(&conn, 256);
    conn.execute_batch(
        "UPDATE encrypted_media_epoch_secrets SET retention_managed = 0
                        WHERE source_epoch % 2 = 0;",
    )
    .unwrap();
    conn.execute_batch(
        "INSERT INTO message_timeline(group_id_hex, message_id_hex, direction, sender,
             plaintext, kind, tags_json, timeline_at, received_at, reactions_json)
         SELECT group_id_hex, message_id_hex, direction, sender, plaintext, kind,
             tags_json, recorded_at, received_at, '{}' FROM app_events;",
    )
    .unwrap();
    let contents = |conn: &rusqlite::Connection| {
        let mut rows = Vec::new();
        for table in ["encrypted_media_epoch_secrets", "message_timeline"] {
            let mut stmt = conn
                .prepare(&format!("SELECT * FROM {table} ORDER BY rowid"))
                .unwrap();
            let columns = (0..stmt.column_count())
                .filter(|&i| {
                    !matches!(
                        stmt.column_name(i).unwrap(),
                        "edit_json"
                            | "deletion_source"
                            | "recipient_confirmed"
                            | "agent_stream_json"
                            | "timeline_order_seq"
                    )
                })
                .collect::<Vec<_>>();
            rows.extend(
                stmt.query_map([], |row| {
                    columns
                        .iter()
                        .copied()
                        .map(|i| row.get::<_, rusqlite::types::Value>(i))
                        .collect::<rusqlite::Result<Vec<_>>>()
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap(),
            );
        }
        rows
    };
    let before = contents(&conn);
    super::run_all(&mut conn).unwrap();
    super::run_all(&mut conn).unwrap();
    let tx = conn.transaction().unwrap();
    super::migration_0068_media_epoch_index::apply(&tx).unwrap();
    super::migration_0069_chat_readiness_index::apply(&tx).unwrap();
    tx.commit().unwrap();
    assert_eq!(contents(&conn), before);
    assert_integrity(&conn);
}

#[test]
fn chat_readiness_query_work() {
    let _measurement = QUERY_MEASUREMENT.lock().unwrap();
    for count in [256, 16_384] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        {
            let conn = store.lock().unwrap();
            conn.execute_batch(
                "INSERT INTO account_groups(group_id_hex, endpoint, updated_at)
                                VALUES ('aa', 'fixture', 0);",
            )
            .unwrap();
            conn.execute(
                "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x < ?1)
                 INSERT INTO app_events(group_id_hex, message_id_hex, source_message_id_hex,
                     direction, sender, plaintext, kind, tags_json, recorded_at, received_at)
                 SELECT 'aa', printf('%064x', x), printf('%064x', x),
                     'received', 'sender', 'text', 9, '[]', x, x FROM n",
                [count],
            )
            .unwrap();
            conn.execute_batch(
                "INSERT INTO message_timeline(group_id_hex, message_id_hex, source_message_id_hex,
                     direction, sender, plaintext, kind, tags_json, timeline_at, received_at, reactions_json)
                 SELECT group_id_hex, message_id_hex, source_message_id_hex, direction, sender,
                     plaintext, kind, tags_json, recorded_at, received_at,
                     '{\"by_emoji\":{},\"user_reactions\":[]}' FROM app_events;",
            ).unwrap();
        }
        app.refresh_chat_list_rows("local", &|_, _| false).unwrap();
        let changes = store.lock().unwrap().total_changes();
        {
            measured(&store, &format!("chat readiness rows={count}"), 700, || {
                app.ensure_chat_list_rows("local", &|_, _| panic!("unexpected rebuild"))
                    .unwrap();
            });
        }
        assert_eq!(store.lock().unwrap().total_changes(), changes);
        store
            .lock()
            .unwrap()
            .execute_batch(
                "UPDATE chat_list_rows SET updated_at = 100000;
             UPDATE message_timeline SET received_at = 100001, deleted = 1
             WHERE rowid = 1;
             DELETE FROM chat_list_unread_dirty_messages;",
            )
            .unwrap();
        app.ensure_chat_list_rows("local", &|_, _| false).unwrap();
        let updated = scalar_i64(
            &store.lock().unwrap(),
            "SELECT updated_at FROM chat_list_rows WHERE group_id_hex = 'aa'",
        );
        assert!(updated > 100000);
        app.ensure_chat_list_rows("local", &|_, _| panic!("unexpected rebuild"))
            .unwrap();
    }
}

#[test]
fn pinned_chat_query_work() {
    let _measurement = QUERY_MEASUREMENT.lock().unwrap();
    for count in [64, 4_096] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        {
            let conn = store.lock().unwrap();
            conn.execute(
                "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x < ?1)
                 INSERT INTO account_groups(group_id_hex, endpoint, updated_at)
                 SELECT printf('%064x', x), 'fixture', 0 FROM n",
                [count],
            )
            .unwrap();
            conn.execute_batch(
                "INSERT INTO chat_list_rows(group_id_hex, updated_at)
                 SELECT group_id_hex, 0 FROM account_groups;
                 INSERT INTO chat_pin_positions(group_id_hex, ordinal)
                 SELECT group_id_hex, rowid * 3 FROM account_groups;",
            )
            .unwrap();
        }
        {
            let rows = measured(
                &store,
                &format!("pinned chats rows={count}"),
                // Includes the bounded source join and two output columns for
                // pinned preview retention. System provenance still skips its
                // separate authenticated-event probe for ordinary/empty rows.
                count * 192,
                || app.chat_list_rows(crate::ChatListQuery::default()).unwrap(),
            );
            assert_eq!(rows.len(), count as usize);
            for (position, row) in rows.iter().enumerate() {
                assert!(row.pinned);
                assert_eq!(row.pinned_position, Some(position as u32));
                assert_eq!(row.group_id_hex, format!("{:064x}", position + 1));
            }
        }
        let first = format!("{:064x}", 1);
        let last = format!("{count:064x}");
        store
            .lock()
            .unwrap()
            .execute(
                "DELETE FROM chat_list_rows WHERE group_id_hex = ?1",
                [&first],
            )
            .unwrap();
        let rows = app.chat_list_rows(crate::ChatListQuery::default()).unwrap();
        assert_eq!(rows[0].pinned_position, Some(1));
        assert_eq!(
            app.chat_list_row(&last).unwrap().unwrap(),
            *rows.last().unwrap()
        );
        {
            let conn = store.lock().unwrap();
            conn.execute(
                "UPDATE account_groups SET archived = 1 WHERE group_id_hex = ?1",
                [&last],
            )
            .unwrap();
            conn.execute(
                "UPDATE chat_list_rows SET archived = 1 WHERE group_id_hex = ?1",
                [&last],
            )
            .unwrap();
        }
        assert_eq!(
            app.chat_list_rows(crate::ChatListQuery::default())
                .unwrap()
                .len(),
            count as usize - 2
        );
        let rows = app
            .chat_list_rows(crate::ChatListQuery {
                include_archived: true,
            })
            .unwrap();
        let archived = rows.last().unwrap();
        assert_eq!(archived.group_id_hex, last);
        assert!(!archived.pinned);
        assert_eq!(archived.pinned_position, None);
    }
}

#[test]
fn report_backfill_skips_ordinary_history_with_bounded_query_work() {
    let _measurement = QUERY_MEASUREMENT.lock().unwrap();
    let mut previous_steps = None;
    for count in [256, 4_096] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        seed_query_history(&store.lock().unwrap(), count);
        store
            .lock()
            .unwrap()
            .execute_batch(
                "UPDATE content_report_backfill SET after_order=0,
             through_order=(SELECT MAX(insert_order) FROM app_events)",
            )
            .unwrap();
        let (updates, steps) = measure(&store, || {
            store.app_storage().backfill_content_reports(100).unwrap()
        });
        assert!(
            updates.is_empty(),
            "ordinary history must not be rebroadcast"
        );
        assert!(steps < 200, "empty candidate scan used {steps} VM steps");
        if let Some(previous) = previous_steps.replace(steps) {
            assert_eq!(steps, previous, "work must not grow with ordinary history");
        }
        let finished: bool = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT after_order=through_order FROM content_report_backfill",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(finished, "an empty candidate prefix completes in one tick");
    }
}

/// Recovery hot-path queries stay bounded and read-only as active units and
/// reconciliation inventory grow sixteenfold.
#[test]
fn recovery_hot_path_queries_stay_bounded_and_read_only() {
    use crate::{RecoveryRelayCaps, TransportReconciliationRoute};

    let _measurement = QUERY_MEASUREMENT.lock().unwrap();
    let route = TransportReconciliationRoute::Group([0x42; 32]);
    let relay = "wss://hot-path.example";
    let mut previous = None;
    for count in [256i64, 4_096] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        {
            let conn = store.lock().unwrap();
            seed_fixture_numbers(&conn, count);
            conn.execute(
                "INSERT INTO account_recovery_units (route_kind, route_id, relay, state, probe)
                 SELECT 1, CAST(printf('%032x', x) AS BLOB), ?1, 0, 0
                 FROM fixture_numbers",
                [relay],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO transport_reconciliation_route_state (route_kind, route_id, inventory_since)
                 VALUES (1, ?1, 100)",
                [&[0x42u8; 32][..]],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO transport_reconciliation_items (route_kind, route_id, event_id, created_at)
                 SELECT 1, ?1, CAST(printf('%032x', x) AS BLOB), 1000 + x
                 FROM fixture_numbers",
                [&[0x42u8; 32][..]],
            )
            .unwrap();
            conn.execute_batch("DROP TABLE fixture_numbers;").unwrap();
        }
        let app = store.app_storage();
        let changes_before = store.lock().unwrap().total_changes();
        let (armed, probe_steps) =
            measure(&store, || app.arm_due_recovery_probes(10_000, 10).unwrap());
        assert_eq!(armed, 0);
        let (pending, pending_steps) = measure(&store, || app.pending_recovery_probes(10).unwrap());
        assert!(pending.is_empty());
        let (parked, parked_steps) = measure(&store, || app.parked_recovery_routes().unwrap());
        assert!(parked.is_empty());
        let (inv, inv_steps) = measure(&store, || {
            app.transport_reconciliation_inventory_in_range(&route, 10_000, 1_101, 1_105)
                .unwrap()
        });
        assert_eq!(inv.items.len(), 5);
        let routes = (0u8..64)
            .map(|i| TransportReconciliationRoute::Group([i; 32]))
            .collect::<Vec<_>>();
        let (released, released_steps) = measure(&store, || {
            app.recovery_coverage_newest_released(&routes).unwrap()
        });
        assert!(released.is_empty());
        assert_eq!(
            store.lock().unwrap().total_changes(),
            changes_before,
            "hot-path reads must not write"
        );
        let caps = RecoveryRelayCaps {
            max_limit: Some(500),
            negentropy: true,
        };
        let (rearmed, caps_steps) = measure(&store, || {
            app.record_recovery_relay_caps(relay, Some(caps), 10_000)
                .unwrap()
        });
        assert_eq!(rearmed, 0);

        let steps = (
            probe_steps,
            pending_steps,
            parked_steps,
            inv_steps,
            released_steps,
            caps_steps,
        );
        for (operation, work) in [
            ("arm_due_recovery_probes", probe_steps),
            ("pending_recovery_probes", pending_steps),
            ("parked_recovery_routes", parked_steps),
            ("newest_released", released_steps),
        ] {
            assert!(work < 100, "{operation} used {work}");
        }
        if let Some(prev) = previous.replace(steps) {
            assert_eq!(steps.0, prev.0, "arm_due_recovery_probes grew with rows");
            assert_eq!(steps.1, prev.1, "pending_recovery_probes grew with rows");
            assert_eq!(steps.2, prev.2, "parked_recovery_routes grew with rows");
            assert!(
                steps.3 <= prev.3 + 20,
                "inventory_in_range grew from {} to {}",
                prev.3,
                steps.3
            );
            assert_eq!(steps.4, prev.4, "newest_released grew with rows");
            assert_eq!(steps.5, prev.5, "record_recovery_relay_caps grew with rows");
        }
    }
}

/// Expiring-group discovery costs the number of groups holding an expiry, not
/// their rows: a group whose unread backlog the sweep keeps deferring, with
/// 64 times more expired rows, takes the same bounded work, and the read still
/// finds every group with an expired row (mdk#3986).
#[test]
fn expiring_group_discovery_query_work() {
    let _measurement = QUERY_MEASUREMENT.lock().unwrap();
    for count in [256, 16_384] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store
            .lock()
            .unwrap()
            .execute(
                "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x < ?1)
                 INSERT INTO app_events(group_id_hex, message_id_hex, source_message_id_hex,
                     direction, sender, plaintext, kind, tags_json, recorded_at, received_at,
                     retention_seconds, retention_expires_at)
                 SELECT 'bb', printf('%064x', x), printf('%064x', x),
                     'received', 'sender', 'text', 9, '[]', x, x, 1, x + 1 FROM n
                 UNION ALL SELECT 'aa', printf('a%063x', 1), printf('a%063x', 1),
                     'received', 'sender', 'text', 9, '[]', 1, 1, 1, 2
                 UNION ALL SELECT 'cc', printf('c%063x', 1), printf('c%063x', 1),
                     'received', 'sender', 'text', 9, '[]', 1, 1, 1000000, 1000001",
                [count],
            )
            .unwrap();
        let groups = measured(
            &store,
            &format!("expiring groups rows={count}"),
            400,
            || {
                store
                    .app_storage()
                    .groups_with_expiring_app_events(1_000_000)
                    .unwrap()
            },
        );
        assert_eq!(groups, ["aa", "bb"]);
    }
}

/// The retention scan's unread check costs the chat's unread rows, not its
/// read history: with a read marker and one unread expired row holding the
/// group back, 64 times more expired read rows take the same bounded work, and
/// the scan still reports the group as held back by an unread row (mdk#3986).
#[test]
fn retention_scan_unread_check_query_work() {
    let _measurement = QUERY_MEASUREMENT.lock().unwrap();
    let seed = |store: &SqliteAccountStorage, first: i64, last: i64| {
        store
            .lock()
            .unwrap()
            .execute(
                "WITH RECURSIVE n(x) AS (VALUES(?1) UNION ALL SELECT x+1 FROM n WHERE x < ?2)
                 INSERT INTO app_events(group_id_hex, message_id_hex, source_message_id_hex,
                     direction, sender, plaintext, kind, tags_json, recorded_at, received_at,
                     retention_seconds, retention_expires_at)
                 SELECT 'aa', printf('%064x', x), printf('%064x', x),
                     'received', 'sender', 'text', 9, '[]', x, x, 1, x + 1 FROM n",
                [first, last],
            )
            .unwrap();
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO message_timeline(group_id_hex, message_id_hex, source_message_id_hex,
                     direction, sender, plaintext, kind, tags_json, timeline_at, received_at, reactions_json)
                 SELECT group_id_hex, message_id_hex, source_message_id_hex, direction, sender,
                     plaintext, kind, tags_json, recorded_at, received_at,
                     '{\"by_emoji\":{},\"user_reactions\":[]}' FROM app_events
                 WHERE recorded_at BETWEEN ?1 AND ?2",
                [first, last],
            )
            .unwrap();
    };
    let no_mentions = |_: &str, _: &[Vec<String>]| false;
    for count in [256, 16_384] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        store
            .lock()
            .unwrap()
            .execute_batch(
                "INSERT INTO account_groups(group_id_hex, endpoint, updated_at)
                                VALUES ('aa', 'fixture', 0);",
            )
            .unwrap();
        // Every row before the marker is read, then one more arrives unread.
        seed(&store, 1, count);
        app.initialize_chat_read_state("local", "aa", &no_mentions)
            .unwrap();
        app.mark_timeline_message_read("local", "aa", &format!("{count:064x}"), &no_mentions)
            .unwrap();
        seed(&store, count + 1, count + 1);
        let scan = measured(
            &store,
            &format!("retention unread check rows={count}"),
            400,
            || {
                app.retention_expiry_scan("local", "aa", 1_000_000, 999_995)
                    .unwrap()
            },
        );
        assert!(
            scan.expired_unread,
            "the one unread expired row holds the group back"
        );
        assert!(scan.expired_rows);
    }
}

/// Multi-hop PQ `ReInit` timeline and conversation-window reads query each hop
/// individually via `idx_message_timeline_group_canonical_order` with zero
/// `USE TEMP B-TREE FOR ORDER BY`, keeping VM work flat (`O(limit)`) as lineage
/// history grows sixteenfold across hops (mdk#4624).
#[test]
fn reinit_multihop_timeline_and_conversation_window_query_work() {
    use crate::{
        ConversationOpenAnchorOutcome, ConversationOpenQuery, ConversationOpenTarget,
        ConversationWindowQuery, TimelineMessageQuery, TimelinePagination,
    };
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::cell::RefCell;

    thread_local! {
        static TRACED_SQL: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }
    fn capture_sql(event: TraceEvent<'_>) {
        if let TraceEvent::Stmt(stmt, _) = event {
            let sql = stmt
                .expanded_sql()
                .unwrap_or_else(|| stmt.sql().into_owned());
            TRACED_SQL.with_borrow_mut(|sqls| {
                sqls.push(sql);
            });
        }
    }

    let _measurement = QUERY_MEASUREMENT.lock().unwrap();
    let g1 = "11".repeat(16);
    let g2 = "22".repeat(16);
    let g3 = "33".repeat(16);
    let no_mentions = |_: &str, _: &[Vec<String>]| false;

    let mut previous = None;
    for count in [256_i64, 4_096_i64] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        {
            let conn = store.lock().unwrap();
            for (g, ts) in [(&g1, 100), (&g2, 200), (&g3, 300)] {
                conn.execute(
                    "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                     VALUES (?1, 'fixture', 'member', ?2)",
                    rusqlite::params![g, ts],
                )
                .unwrap();
            }
            conn.execute_batch(&format!(
                "INSERT INTO app_group_reinit_continuity
                 (predecessor_group_id_hex, successor_group_id_hex, old_group_epoch, new_ciphersuite, stitched_at)
                 VALUES
                    ('{g1}', '{g2}', 5000, 32, 200),
                    ('{g2}', '{g3}', 5000, 32, 300);"
            ))
            .unwrap();
            for (hop_idx, g) in [&g1, &g2, &g3].into_iter().enumerate() {
                let prefix = match hop_idx {
                    0 => "a",
                    1 => "b",
                    _ => "c",
                };
                conn.execute(
                    "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x < ?1)
                     INSERT INTO app_events(group_id_hex, message_id_hex, source_message_id_hex,
                         source_epoch, direction, sender, plaintext, kind, tags_json, recorded_at, received_at)
                     SELECT ?2, printf(?3 || '%063x', x), printf('s' || ?3 || '%062x', x),
                         x, 'received', 'sender', 'hello', 9, '[]', x, x FROM n",
                    rusqlite::params![count, g, prefix],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO message_timeline(group_id_hex, message_id_hex, source_message_id_hex,
                         source_epoch, direction, sender, plaintext, kind, tags_json, timeline_at,
                         received_at, reactions_json)
                     SELECT group_id_hex, message_id_hex, source_message_id_hex, source_epoch,
                         direction, sender, plaintext, kind, tags_json, recorded_at, received_at,
                         '{\"by_emoji\":{},\"user_reactions\":[]}'
                     FROM app_events WHERE group_id_hex = ?1",
                    [g],
                )
                .unwrap();
            }
        }
        app.initialize_chat_read_state("local", &g3, &no_mentions)
            .unwrap();

        // Capture every executed SQL statement on the smaller fixture and verify
        // EXPLAIN QUERY PLAN has zero temp B-tree sorts on message_timeline.
        if count == 256 {
            let assert_no_temp_btree = |label: &str, action: &dyn Fn()| {
                TRACED_SQL.with_borrow_mut(Vec::clear);
                store
                    .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_STMT, Some(capture_sql))
                    .unwrap();
                action();
                store
                    .trace_queries_for_test(TraceEventCodes::empty(), None)
                    .unwrap();
                let sqls = TRACED_SQL.with_borrow(Clone::clone);
                let conn = store.lock().unwrap();
                let mut saw_canonical_index = false;
                for sql in sqls {
                    if !sql.contains("visible_message_timeline")
                        && !sql.contains("message_timeline")
                    {
                        continue;
                    }
                    let mut stmt = conn
                        .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                        .unwrap_or_else(|err| panic!("{label}: EXPLAIN failed for {sql}: {err}"));
                    let details: Vec<String> = stmt
                        .query_map([], |row| row.get::<_, String>(3))
                        .unwrap()
                        .collect::<Result<Vec<_>, _>>()
                        .unwrap();
                    if details
                        .iter()
                        .any(|d| d.contains("idx_message_timeline_group_canonical_order"))
                    {
                        saw_canonical_index = true;
                    }
                    assert!(
                        !details.iter().any(|d| d.contains("TEMP B-TREE")),
                        "{label}: multi-hop query forced TEMP B-TREE sort!\nSQL: {sql}\nPLAN: {details:#?}"
                    );
                }
                assert!(
                    saw_canonical_index,
                    "{label}: expected idx_message_timeline_group_canonical_order in query plan"
                );
            };

            let boundary_g3 = format!("c{:063x}", 10);
            let boundary_g1 = format!("a{:063x}", count - 5);
            assert_no_temp_btree("timeline_latest", &|| {
                let page = app
                    .message_timeline(TimelineMessageQuery {
                        group_id_hex: Some(g3.clone()),
                        pagination: TimelinePagination {
                            limit: Some(50),
                            ..Default::default()
                        },
                        ..Default::default()
                    })
                    .unwrap();
                assert_eq!(page.messages.len(), 50);
                assert!(page.has_more_before);
            });
            assert_no_temp_btree("timeline_before_cross_hop", &|| {
                let page = app
                    .message_timeline(TimelineMessageQuery {
                        group_id_hex: Some(g3.clone()),
                        pagination: TimelinePagination {
                            before: Some(10),
                            before_message_id: Some(boundary_g3.clone()),
                            limit: Some(50),
                            ..Default::default()
                        },
                        ..Default::default()
                    })
                    .unwrap();
                assert_eq!(page.messages.len(), 50);
                assert!(page.has_more_before);
            });
            assert_no_temp_btree("timeline_after_cross_hop", &|| {
                let page = app
                    .message_timeline(TimelineMessageQuery {
                        group_id_hex: Some(g3.clone()),
                        pagination: TimelinePagination {
                            after: Some(u64::try_from(count - 5).unwrap()),
                            after_message_id: Some(boundary_g1.clone()),
                            limit: Some(50),
                            ..Default::default()
                        },
                        ..Default::default()
                    })
                    .unwrap();
                assert_eq!(page.messages.len(), 50);
                assert!(page.has_more_after);
            });
            assert_no_temp_btree("conversation_window_latest", &|| {
                let snap = app
                    .conversation_window(
                        &g3,
                        ConversationWindowQuery {
                            opening: ConversationOpenQuery {
                                target: ConversationOpenTarget::Latest,
                                limit: 50,
                            },
                            before_anchor: None,
                        },
                    )
                    .unwrap();
                assert_eq!(snap.page.messages.len(), 50);
                assert!(snap.page.has_more_before);
            });
            // Also verify Anchor recovery (neighbor_key) when anchor row at hop boundary is deleted!
            let anchor_target = format!("c{:063x}", 1);
            let anchor_snap = app
                .conversation_window(
                    &g3,
                    ConversationWindowQuery {
                        opening: ConversationOpenQuery {
                            target: ConversationOpenTarget::Message(anchor_target.clone()),
                            limit: 10,
                        },
                        before_anchor: Some(5),
                    },
                )
                .unwrap();
            let anchor = anchor_snap.anchors[5].clone();
            store
                .lock()
                .unwrap()
                .execute(
                    "DELETE FROM message_timeline WHERE group_id_hex = ?1 AND message_id_hex = ?2",
                    rusqlite::params![&g3, &anchor_target],
                )
                .unwrap();
            app.refresh_chat_list_row("local", &g3, &no_mentions)
                .unwrap();
            let expected_recovered = format!("c{:063x}", 2);
            assert_no_temp_btree("conversation_window_anchor_recovery", &|| {
                let snap = app
                    .conversation_window(
                        &g3,
                        ConversationWindowQuery {
                            opening: ConversationOpenQuery {
                                target: ConversationOpenTarget::Anchor(anchor.clone()),
                                limit: 10,
                            },
                            before_anchor: Some(5),
                        },
                    )
                    .unwrap();
                assert_eq!(snap.page.messages.len(), 10);
                assert_eq!(
                    snap.anchor,
                    ConversationOpenAnchorOutcome::RecoveredNext { index: 5 }
                );
                assert_eq!(snap.page.messages[5].message_id_hex, expected_recovered);
            });
        }

        // Measure VM steps across 16x history growth (256 -> 4,096 rows per hop).
        let (latest_page, latest_steps) = measure(&store, || {
            app.message_timeline(TimelineMessageQuery {
                group_id_hex: Some(g3.clone()),
                pagination: TimelinePagination {
                    limit: Some(50),
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap()
        });
        assert_eq!(latest_page.messages.len(), 50);
        assert!(latest_page.has_more_before);

        let cross_cursor = format!("c{:063x}", 10);
        let (before_page, before_steps) = measure(&store, || {
            app.message_timeline(TimelineMessageQuery {
                group_id_hex: Some(g3.clone()),
                pagination: TimelinePagination {
                    before: Some(10),
                    before_message_id: Some(cross_cursor.clone()),
                    limit: Some(50),
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap()
        });
        assert_eq!(before_page.messages.len(), 50);
        assert!(before_page.has_more_before);

        let after_cursor = format!("a{:063x}", count - 5);
        let (after_page, after_steps) = measure(&store, || {
            app.message_timeline(TimelineMessageQuery {
                group_id_hex: Some(g3.clone()),
                pagination: TimelinePagination {
                    after: Some(u64::try_from(count - 5).unwrap()),
                    after_message_id: Some(after_cursor.clone()),
                    limit: Some(50),
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap()
        });
        assert_eq!(after_page.messages.len(), 50);
        assert!(after_page.has_more_after);

        let (window_snap, window_steps) = measure(&store, || {
            app.conversation_window(
                &g3,
                ConversationWindowQuery {
                    opening: ConversationOpenQuery {
                        target: ConversationOpenTarget::Latest,
                        limit: 50,
                    },
                    before_anchor: None,
                },
            )
            .unwrap()
        });
        assert_eq!(window_snap.page.messages.len(), 50);
        assert!(window_snap.page.has_more_before);

        // Sparse exact-row refresh (`message_timeline_for_rows`) must stay on
        // the `(group_id_hex, message_id_hex)` point-lookup path rather than
        // scanning the full canonical index per hop.
        let sparse_keys = [
            (g3.clone(), 0u32, format!("a{:063x}", 1)),
            (g3.clone(), 1u32, format!("b{:063x}", 1)),
            (g3.clone(), 2u32, format!("c{:063x}", 2)),
        ];
        let (sparse_rows, sparse_steps) = measure(&store, || {
            app.message_timeline_for_rows(
                TimelineMessageQuery {
                    group_id_hex: Some(g3.clone()),
                    ..Default::default()
                },
                &sparse_keys,
            )
            .unwrap()
        });
        assert_eq!(sparse_rows.len(), 3);

        let steps = (
            latest_steps,
            before_steps,
            after_steps,
            window_steps,
            sparse_steps,
        );
        if let Some(prev) = previous.replace(steps) {
            // B-tree depth grows by at most ~1 level on 16x rows; linear full-lineage
            // scan + temp B-tree sort would grow >10x. Allow a small logarithmic slack.
            assert!(
                steps.0 <= prev.0 + 400,
                "multi-hop timeline latest grew from {} to {}",
                prev.0,
                steps.0
            );
            assert!(
                steps.1 <= prev.1 + 400,
                "multi-hop timeline before grew from {} to {}",
                prev.1,
                steps.1
            );
            assert!(
                steps.2 <= prev.2 + 400,
                "multi-hop timeline after grew from {} to {}",
                prev.2,
                steps.2
            );
            assert!(
                steps.3 <= prev.3 + 400,
                "multi-hop conversation_window grew from {} to {}",
                prev.3,
                steps.3
            );
            assert!(
                steps.4 <= prev.4 + 400,
                "multi-hop message_timeline_for_rows grew from {} to {}",
                prev.4,
                steps.4
            );
        }
    }
}

/// Extracting the `DELETE FROM attachment_acquisition ...` body from each
/// `attachment_acquisition_source_*` trigger lets `EXPLAIN QUERY PLAN` check
/// the live schema's trigger SQL rather than a copy that could drift.
fn explain_attachment_acquisition_trigger(
    conn: &rusqlite::Connection,
    trigger_name: &str,
) -> Vec<(i64, i64, String)> {
    let sql: String = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = ?1",
            [trigger_name],
            |row| row.get(0),
        )
        .unwrap();
    let (_, after_begin) = sql
        .split_once("BEGIN")
        .unwrap_or_else(|| panic!("trigger {trigger_name} missing BEGIN: {sql}"));
    let (body, _) = after_begin
        .rsplit_once("END")
        .unwrap_or_else(|| panic!("trigger {trigger_name} missing END: {sql}"));
    let statement_sql = body
        .trim()
        .trim_end_matches(';')
        .replace("NEW.group_id_hex", "?1")
        .replace("NEW.message_id_hex", "?2");
    let mut stmt = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {statement_sql}"))
        .unwrap();
    stmt.query_map(["aa", "media-msg"], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, String>(3)?,
        ))
    })
    .unwrap()
    .collect::<Result<Vec<_>, _>>()
    .unwrap()
}

/// `attachment_acquisition_source_INSERT` and `attachment_acquisition_source_UPDATE`
/// must do O(1) indexed point lookups per touched `attachment_acquisition` row,
/// never scanning `message_timeline` or `app_events` across the account (mdk#4623).
#[test]
fn attachment_acquisition_timeline_triggers_avoid_full_scans() {
    use crate::app::caches::CacheRebuildContext;
    use crate::app::timeline::rebuild_message_timeline_preserving_recovered_tags_tx;

    let _measurement = QUERY_MEASUREMENT.lock().unwrap();
    let no_mentions = |_: &str, _: &[Vec<String>]| false;
    let cache_context = CacheRebuildContext {
        local_account_id_hex: "aa",
        mention_classifier: &no_mentions,
    };
    let imeta_slot = r#"["imeta","url https://example.com/photo.bin","m image/png"]"#;
    let media_json = format!(r#"{{"imeta":[{imeta_slot}]}}"#);
    let tags_json = format!("[{imeta_slot}]");

    {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.app_storage().install_caches(&cache_context).unwrap();
        let conn = store.lock().unwrap();
        for trigger in [
            "attachment_acquisition_source_INSERT",
            "attachment_acquisition_source_UPDATE",
        ] {
            let plan = explain_attachment_acquisition_trigger(&conn, trigger);
            assert!(
                plan.iter().all(|(_, _, detail)| {
                    (!detail.starts_with("SCAN ") || detail.contains("VIRTUAL TABLE"))
                        && !detail.contains("AUTOMATIC COVERING INDEX")
                        && !detail.contains("CO-ROUTINE attachment_history_source")
                }),
                "{trigger} must not scan message_timeline/app_events or materialize attachment_history_source: {plan:#?}"
            );
            // Match each `NOT EXISTS` arm under its own top-level `CORRELATED SCALAR SUBQUERY`
            // parent id so the reaction arm's `EXISTS (... FROM message_timeline t ...)` cannot
            // satisfy the chat arm's primary-key seek assertion.
            let top_subqueries: Vec<i64> = plan
                .iter()
                .filter(|(_, parent, detail)| {
                    *parent == 0 && detail.starts_with("CORRELATED SCALAR SUBQUERY ")
                })
                .map(|(id, _, _)| *id)
                .collect();
            assert_eq!(
                top_subqueries.len(),
                2,
                "{trigger} must compile into two separate top-level correlated subqueries (chat + reaction): {plan:#?}"
            );
            let chat_subquery_id = top_subqueries[0];
            let reaction_subquery_id = top_subqueries[1];
            assert!(
                plan.iter().any(|(_, parent, detail)| {
                    *parent == chat_subquery_id
                        && detail.starts_with(
                            "SEARCH t USING INDEX sqlite_autoindex_message_timeline_1 (group_id_hex=? AND message_id_hex=?)",
                        )
                }),
                "{trigger} chat arm (parent={chat_subquery_id}) must seek message_timeline by full primary key (group_id_hex, message_id_hex): {plan:#?}"
            );
            assert!(
                plan.iter().any(|(_, parent, detail)| {
                    *parent == reaction_subquery_id
                        && detail.starts_with(
                            "SEARCH a USING INDEX sqlite_autoindex_app_events_1 (group_id_hex=? AND message_id_hex=?)",
                        )
                }),
                "{trigger} reaction arm (parent={reaction_subquery_id}) must seek app_events by full primary key (group_id_hex, message_id_hex): {plan:#?}"
            );
            let timeline_pk_seeks = plan
                .iter()
                .filter(|(_, _, detail)| {
                    (detail.starts_with("SEARCH t USING INDEX ")
                        || detail.starts_with("SEARCH t EXISTS USING INDEX "))
                        && detail.contains(
                            "sqlite_autoindex_message_timeline_1 (group_id_hex=? AND message_id_hex=?)",
                        )
                })
                .count();
            assert_eq!(
                timeline_pk_seeks, 2,
                "{trigger} must seek message_timeline by full primary key in both chat and reaction arms: {plan:#?}"
            );
        }
    }

    let measure_case = |bb_count: i64, aa_extra_count: i64| -> (i64, i64, i64) {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.app_storage().install_caches(&cache_context).unwrap();
        {
            let conn = store.lock().unwrap();
            conn.execute_batch(
                "INSERT INTO account_groups(group_id_hex, endpoint, updated_at, pending_confirmation)
                 VALUES ('aa', 'fixture', 0, 0), ('bb', 'fixture', 0, 0);",
            )
            .unwrap();
            // Seed an unrelated group (`bb`) with chat messages and kind-7 reactions
            // so any account-wide scan scales with `bb_count`.
            conn.execute(
                "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x < ?1)
                 INSERT INTO app_events(group_id_hex, message_id_hex, source_message_id_hex,
                     source_epoch, direction, sender, plaintext, kind, tags_json, recorded_at, received_at)
                 SELECT 'bb', printf('b%063x', x), printf('sb%062x', x), 1, 'received', 'bob',
                     CASE WHEN x % 2 = 0 THEN ':wave:' ELSE 'hello' END,
                     CASE WHEN x % 2 = 0 THEN 7 ELSE 9 END,
                     CASE WHEN x % 2 = 0 THEN '[[\"e\",\"target\"],[\"emoji\",\"wave\",\"https://example.com/w.png\"]]' ELSE '[]' END,
                     x, x
                 FROM n",
                [bb_count],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_timeline(group_id_hex, message_id_hex, source_message_id_hex,
                     source_epoch, direction, sender, plaintext, kind, tags_json, timeline_at,
                     received_at, reactions_json)
                 SELECT group_id_hex, message_id_hex, source_message_id_hex, source_epoch,
                     direction, sender, plaintext, kind, tags_json, recorded_at, received_at,
                     '{\"by_emoji\":{},\"user_reactions\":[]}'
                 FROM app_events WHERE group_id_hex = 'bb' AND kind = 9",
                [],
            )
            .unwrap();

            if aa_extra_count > 0 {
                conn.execute(
                    "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x < ?1)
                     INSERT INTO app_events(group_id_hex, message_id_hex, source_message_id_hex,
                         source_epoch, direction, sender, plaintext, kind, tags_json, recorded_at, received_at)
                     SELECT 'aa', printf('a%063x', x), printf('sa%062x', x), 3, 'received', 'alice',
                         CASE WHEN x % 2 = 0 THEN ':wave:' ELSE 'photo' END,
                         CASE WHEN x % 2 = 0 THEN 7 ELSE 9 END,
                         CASE WHEN x % 2 = 0 THEN '[[\"e\",\"media-msg\"],[\"emoji\",\"wave\",\"https://example.com/w.png\"]]' ELSE ?2 END,
                         100 + x, 100 + x
                     FROM n",
                    rusqlite::params![aa_extra_count, &tags_json],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO message_timeline(group_id_hex, message_id_hex, source_message_id_hex,
                         source_epoch, direction, sender, plaintext, kind, tags_json, timeline_at,
                         received_at, media_json, reactions_json)
                     SELECT group_id_hex, message_id_hex, source_message_id_hex, source_epoch,
                         direction, sender, plaintext, kind, tags_json, recorded_at, received_at,
                         ?1, '{\"by_emoji\":{},\"user_reactions\":[]}'
                     FROM app_events WHERE group_id_hex = 'aa' AND kind = 9",
                    [&media_json],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO attachment_acquisition(token, group_id_hex, message_id_hex,
                         attachment_index, source_message_id_hex, source_epoch, slot_json,
                         plaintext_digest, state, due)
                     SELECT CAST(printf('a%015x', rowid) AS BLOB), group_id_hex, message_id_hex, 0,
                         source_message_id_hex, source_epoch, ?1, zeroblob(32), 0, 0
                     FROM app_events WHERE group_id_hex = 'aa' AND kind = 9",
                    [imeta_slot],
                )
                .unwrap();
            }

            // Target row (`media-msg`) in `aa` for single-message update and invalidation probes.
            conn.execute(
                "INSERT INTO app_events(group_id_hex, message_id_hex, source_message_id_hex,
                     source_epoch, direction, sender, plaintext, kind, tags_json, recorded_at, received_at)
                 VALUES ('aa', 'media-msg', 'src-media-msg', 3, 'received', 'alice', 'photo', 9, ?1, 10, 10)",
                [&tags_json],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_timeline(group_id_hex, message_id_hex, source_message_id_hex,
                     source_epoch, direction, sender, plaintext, kind, tags_json, timeline_at,
                     received_at, media_json, reactions_json)
                 VALUES ('aa', 'media-msg', 'src-media-msg', 3, 'received', 'alice', 'photo', 9,
                     ?1, 10, 10, ?2, '{\"by_emoji\":{},\"user_reactions\":[]}')",
                [&tags_json, &media_json],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO attachment_acquisition(token, group_id_hex, message_id_hex,
                     attachment_index, source_message_id_hex, source_epoch, slot_json,
                     plaintext_digest, state, due)
                 VALUES (x'0102030405060708090a0b0c0d0e0f10', 'aa', 'media-msg', 0,
                     'src-media-msg', 3, ?1, zeroblob(32), 0, 0)",
                [imeta_slot],
            )
            .unwrap();
        }

        let expected_aa_acquisitions = (aa_extra_count + 1) / 2 + 1;

        let (_, update_steps) = measure(&store, || {
            store
                .lock()
                .unwrap()
                .execute(
                    "UPDATE message_timeline SET plaintext = 'photo-updated'
                     WHERE group_id_hex = 'aa' AND message_id_hex = 'media-msg'",
                    [],
                )
                .unwrap();
        });
        let (_, rebuild_steps) = measure(&store, || {
            let mut conn = store.lock().unwrap();
            let tx = conn.transaction().unwrap();
            rebuild_message_timeline_preserving_recovered_tags_tx(&tx, "aa").unwrap();
            tx.commit().unwrap();
        });

        // Every matching acquisition row in `aa` must survive both the update and the rebuild.
        let kept: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM attachment_acquisition WHERE group_id_hex = 'aa'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            kept, expected_aa_acquisitions,
            "every matching acquisition row in group aa must be preserved"
        );

        // Also exercise the non-short-circuiting invalidation path (deleted = 1)
        // so both `chat_attachment_history_source` and
        // `reaction_attachment_history_source` execute at runtime.
        let (_, invalidate_steps) = measure(&store, || {
            store
                .lock()
                .unwrap()
                .execute(
                    "UPDATE message_timeline SET deleted = 1
                     WHERE group_id_hex = 'aa' AND message_id_hex = 'media-msg'",
                    [],
                )
                .unwrap();
        });
        let remaining: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM attachment_acquisition
                 WHERE group_id_hex = 'aa' AND message_id_hex = 'media-msg'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            remaining, 0,
            "invalidated acquisition row must be deleted by trigger"
        );

        assert!(
            update_steps < 2_000,
            "timeline UPDATE trigger work must stay bounded (bb={bb_count}, aa_extra={aa_extra_count}, steps={update_steps})"
        );
        assert!(
            invalidate_steps < 2_000,
            "timeline invalidation trigger work must stay bounded (bb={bb_count}, aa_extra={aa_extra_count}, steps={invalidate_steps})"
        );
        (update_steps, rebuild_steps, invalidate_steps)
    };

    // 1. Keep `aa` fixed while unrelated group `bb` grows 16x: update, group-aa
    //    rebuild, and invalidation work must all remain strictly identical.
    let small_bb = measure_case(256, 0);
    let large_bb = measure_case(4_096, 0);
    assert!(
        small_bb.1 < 5_000 && large_bb.1 < 5_000,
        "fixed group-aa rebuild VM work must stay small as bb grows 16x: small={}, large={}",
        small_bb.1,
        large_bb.1
    );
    assert_eq!(
        large_bb.0, small_bb.0,
        "timeline UPDATE trigger VM work must stay constant as unrelated group bb grows 16x"
    );
    assert_eq!(
        large_bb.1, small_bb.1,
        "group aa rebuild VM work must not grow with unrelated group bb"
    );
    assert_eq!(
        large_bb.2, small_bb.2,
        "timeline invalidation trigger VM work must stay constant as unrelated group bb grows 16x"
    );

    // 2. Grow target group `aa` 16x (chat media rows + active acquisition jobs +
    //    kind-7 reactions): single-row update/invalidation work must stay constant
    //    and group-aa rebuild work must scale linearly O(M), not quadratically.
    let small_aa = measure_case(256, 32);
    let large_aa = measure_case(256, 512);
    assert_eq!(
        large_aa.0, small_aa.0,
        "timeline UPDATE trigger VM work must stay constant as group aa grows 16x"
    );
    assert!(
        large_aa.1 <= small_aa.1 * 20,
        "group aa rebuild VM work must scale linearly O(M) with aa's 16x growth, not quadratically O(M*N): small={}, large={}",
        small_aa.1,
        large_aa.1
    );
    assert_eq!(
        large_aa.2, small_aa.2,
        "timeline invalidation trigger VM work must stay constant as group aa grows 16x"
    );
}

/// Capturing a group snapshot must read `openmls_values` through the group
/// index rather than scanning the primary key across every group in the
/// account, while preserving `storage_key` order (mdk#4850).
#[test]
fn snapshot_openmls_values_query_work() {
    use crate::base::test_support::sample_group;
    use crate::protocol::openmls_storage::mls_group_key;
    use openmls_traits::storage::CURRENT_VERSION;

    let _measurement = QUERY_MEASUREMENT.lock().unwrap();
    let target_group = GroupId::new(vec![0xaa; 4]);
    let target_mls_key = mls_group_key(&target_group).unwrap();
    // Labels sort `a < m < z` while storage keys sort `k1 < k2 < k3`, so
    // reading `idx_openmls_values_group (provider_version, group_key, label)`
    // without preserving `storage_key` order would reorder these rows.
    let target_rows: [(&[u8], &[u8], &[u8]); 3] = [
        (b"z-label", b"snap-k1", b"val-1"),
        (b"a-label", b"snap-k2", b"val-2"),
        (b"m-label", b"snap-k3", b"val-3"),
    ];

    let mut previous = None;
    let mut previous_blob: Option<Vec<u8>> = None;
    for unrelated_groups in [16_i64, 256_i64] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store
            .put_group(&sample_group(target_group.clone(), 1, 1))
            .unwrap();
        {
            let conn = store.lock().unwrap();
            for (label, storage_key, value) in target_rows {
                conn.execute(
                    "INSERT INTO openmls_values (provider_version, label, storage_key, group_key, value)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![CURRENT_VERSION, label, storage_key, &target_mls_key, value],
                )
                .unwrap();
            }
            // Seed 16 OpenMLS values per unrelated group (256 vs 4,096 rows)
            // without running ANALYZE, matching production.
            conn.execute(
                "WITH RECURSIVE
                     g(i) AS (VALUES(1) UNION ALL SELECT i + 1 FROM g WHERE i < ?1),
                     k(j) AS (VALUES(1) UNION ALL SELECT j + 1 FROM k WHERE j < 16)
                 INSERT INTO openmls_values (provider_version, label, storage_key, group_key, value)
                 SELECT ?2, CAST('lbl' AS BLOB),
                     CAST(printf('other-%06d-%02d', g.i, k.j) AS BLOB),
                     CAST(printf('grp-%06d', g.i) AS BLOB),
                     x'01'
                 FROM g, k",
                rusqlite::params![unrelated_groups, CURRENT_VERSION],
            )
            .unwrap();
        }

        let (_, steps) = measure(&store, || {
            store
                .create_group_state_snapshot(&target_group, "snap-1")
                .unwrap();
        });

        let blob: Vec<u8> = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT snapshot FROM cgka_group_snapshots WHERE group_id = ?1 AND name = 'snap-1'",
                [target_group.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        // Verify exact byte-order of `storage_key` entries inside the encoded
        // snapshot (`snap-k1` < `snap-k2` < `snap-k3`, not label order).
        let pos = |needle: &[u8]| {
            blob.windows(needle.len())
                .position(|w| w == needle)
                .expect("snapshot blob must contain storage_key")
        };
        assert!(
            pos(b"snap-k1") < pos(b"snap-k2") && pos(b"snap-k2") < pos(b"snap-k3"),
            "snapshot must keep openmls_values ordered by storage_key"
        );
        if let Some(ref prev_blob) = previous_blob {
            assert_eq!(
                &blob, prev_blob,
                "snapshot contents must be identical regardless of unrelated groups"
            );
        } else {
            previous_blob = Some(blob);
        }

        assert!(
            steps < 1_000,
            "snapshot openmls_values work must stay small (unrelated_groups={unrelated_groups}, steps={steps})"
        );
        if let Some(prev) = previous.replace(steps) {
            assert_eq!(
                steps, prev,
                "snapshot openmls_values work must not grow with unrelated groups"
            );
        }
    }
}

/// Listing group-scoped transport fanouts must seek the group index and skip
/// Welcome rows (`group_id IS NULL`), while preserving `insert_order` (mdk#4850).
#[test]
fn list_group_transport_fanouts_query_work() {
    use crate::base::test_support::{gid, mid, sample_group};
    use cgka_traits::maintenance::{
        DurableTransportFanout, TransportFanoutAttemptState, TransportFanoutTarget,
    };
    use cgka_traits::storage::MaintenanceStorage;
    use cgka_traits::transport::{TransportEnvelope, TransportMessage, TransportSource};
    use cgka_traits::types::MemberId;
    use cgka_traits::{Timestamp, TransportEndpoint, TransportPublishTarget};

    let _measurement = QUERY_MEASUREMENT.lock().unwrap();
    let group_a = gid(0x01);
    let group_b = gid(0x02);
    let make_group_fanout = |id: u8, group_id: GroupId| DurableTransportFanout {
        id: mid(id),
        group_id: Some(group_id.clone()),
        evolution_id: None,
        exact_message: TransportMessage {
            id: mid(id),
            payload: vec![id],
            timestamp: Timestamp(100),
            causal_deps: Vec::new(),
            source: TransportSource("nostr".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: vec![id; 32],
            },
        },
        pow_message: None,
        target: TransportPublishTarget::Group {
            group_id,
            transport_group_id: vec![id; 32],
            endpoints: vec![TransportEndpoint("wss://relay.example".into())],
        },
        targets: vec![TransportFanoutTarget {
            endpoint: TransportEndpoint("wss://relay.example".into()),
            state: TransportFanoutAttemptState::Accepted,
            attempt_count: 1,
            last_attempt_at: Some(Timestamp(105)),
            failure_code: None,
        }],
        required_acks: 1,
        evolution_confirmed: false,
        possible_exposure: false,
        created_at: Timestamp(100),
        bounded_until: Some(Timestamp(200)),
    };
    let template_welcome = DurableTransportFanout {
        id: mid(0xff),
        group_id: None,
        evolution_id: None,
        exact_message: TransportMessage {
            id: mid(0xff),
            payload: vec![0xff],
            timestamp: Timestamp(100),
            causal_deps: Vec::new(),
            source: TransportSource("nostr".into()),
            envelope: TransportEnvelope::Welcome {
                recipient: MemberId::new(vec![0x09; 32]),
            },
        },
        pow_message: None,
        target: TransportPublishTarget::Inbox {
            recipient: MemberId::new(vec![0x09; 32]),
            endpoints: vec![TransportEndpoint("wss://relay.example".into())],
        },
        targets: vec![TransportFanoutTarget {
            endpoint: TransportEndpoint("wss://relay.example".into()),
            state: TransportFanoutAttemptState::Accepted,
            attempt_count: 1,
            last_attempt_at: Some(Timestamp(105)),
            failure_code: None,
        }],
        required_acks: 1,
        evolution_confirmed: false,
        possible_exposure: false,
        created_at: Timestamp(100),
        bounded_until: Some(Timestamp(200)),
    };

    let mut previous = None;
    for welcome_count in [256_i64, 4_096_i64] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store
            .put_group(&sample_group(group_a.clone(), 1, 1))
            .unwrap();
        store
            .put_group(&sample_group(group_b.clone(), 1, 1))
            .unwrap();
        // Seed one Welcome template via the public API to obtain valid encoded
        // `record` and `schedule` blobs, then clone it for `welcome_count` rows
        // (no ANALYZE, matching production).
        store.put_transport_fanout(&template_welcome).unwrap();
        let (welcome_record, welcome_schedule): (Vec<u8>, Vec<u8>) = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT record, schedule FROM cgka_transport_fanout WHERE id = ?1",
                [template_welcome.id.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        store.delete_transport_fanout(&template_welcome.id).unwrap();

        // Insert group fanouts with interleaved `group_id` (`group_b`, then
        // `group_a`, then `group_b`) so index order on `(group_id, insert_order)`
        // differs from `insert_order`.
        store
            .put_transport_fanout(&make_group_fanout(1, group_b.clone()))
            .unwrap();
        store
            .put_transport_fanout(&make_group_fanout(2, group_a.clone()))
            .unwrap();
        store
            .put_transport_fanout(&make_group_fanout(3, group_b.clone()))
            .unwrap();

        store
            .lock()
            .unwrap()
            .execute(
                "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x + 1 FROM n WHERE x < ?1)
                 INSERT INTO cgka_transport_fanout (id, group_id, insert_order, record, schedule)
                 SELECT CAST(printf('w%031x', x) AS BLOB), NULL, 100 + x, ?2, ?3 FROM n",
                rusqlite::params![welcome_count, &welcome_record, &welcome_schedule],
            )
            .unwrap();

        let (fanouts, steps) = measure(&store, || store.list_group_transport_fanouts().unwrap());
        let ids: Vec<_> = fanouts.iter().map(|fanout| fanout.id.clone()).collect();
        assert_eq!(
            ids,
            vec![mid(1), mid(2), mid(3)],
            "group transport fanouts must exclude Welcome rows and stay in insert_order"
        );
        assert!(
            steps < 1_000,
            "list_group_transport_fanouts work must stay small (welcome_count={welcome_count}, steps={steps})"
        );
        if let Some(prev) = previous.replace(steps) {
            assert_eq!(
                steps, prev,
                "list_group_transport_fanouts work must not grow with Welcome rows"
            );
        }
    }
}

/// Cursor pagination of `pending_application_authority` must seek directly to
/// `message_id > ?1` on the primary key rather than scanning from the first
/// row on every page.
#[test]
fn pending_application_authority_batch_query_work() {
    use crate::base::test_support::{gid, mid, sample_group, sample_message};
    use cgka_traits::storage::MessageStorage;
    use cgka_traits::{EpochId, GroupEvent, MemberId, MessageId};

    let _measurement = QUERY_MEASUREMENT.lock().unwrap();
    let group = gid(0x11);
    let mut previous = None;
    for total_rows in [64_usize, 1_024_usize] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.put_group(&sample_group(group.clone(), 1, 1)).unwrap();
        // Seed one valid control-message authority row via the public API, then
        // bulk-insert `total_rows` rows in lexicographic `message_id` order
        // without ANALYZE.
        let seed_msg = sample_message(mid(0x01), group.clone(), 1);
        store.put_message(&seed_msg).unwrap();
        let seed_payload =
            cgka_traits::MarmotAppEvent::new("07".repeat(32), 1, 1985, vec![], "payload")
                .encode()
                .unwrap();
        store
            .put_pending_application_event(&GroupEvent::MessageReceived {
                group_id: group.clone(),
                message_id: seed_msg.id.clone(),
                sender: MemberId::new(vec![0x22; 32]),
                sender_leaf_index: None,
                epoch: EpochId(1),
                payload: seed_payload,
                retention: None,
                authority: None,
                encrypted_media_secret: None,
            })
            .unwrap();
        let template_record: Vec<u8> = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT record FROM pending_application_authority WHERE message_id = ?1",
                [seed_msg.id.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        let make_record = |id: &MessageId| -> Vec<u8> {
            let mut value: serde_json::Value = serde_json::from_slice(&template_record).unwrap();
            value["message_id"] = serde_json::to_value(id).unwrap();
            serde_json::to_vec(&value).unwrap()
        };
        let tail_ids: Vec<MessageId> = ((total_rows - 3)..=total_rows)
            .map(|x| MessageId::new(format!("m{x:031x}").into_bytes()))
            .collect();
        {
            let conn = store.lock().unwrap();
            conn.execute("DELETE FROM pending_application_authority", [])
                .unwrap();
            conn.execute(
                "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x + 1 FROM n WHERE x < ?1)
                 INSERT INTO pending_application_authority (message_id, group_id, record)
                 SELECT CAST(printf('m%031x', x) AS BLOB), ?2, ?3 FROM n",
                rusqlite::params![(total_rows - 4) as i64, group.as_slice(), &template_record],
            )
            .unwrap();
            for id in &tail_ids {
                conn.execute(
                    "INSERT INTO pending_application_authority (message_id, group_id, record)
                     VALUES (?1, ?2, ?3)",
                    rusqlite::params![id.as_slice(), group.as_slice(), make_record(id)],
                )
                .unwrap();
            }
        }

        let first_page = store.pending_application_authority_batch(None, 4).unwrap();
        assert_eq!(first_page.len(), 4);
        let cursor = MessageId::new(format!("m{:031x}", total_rows - 4).into_bytes());
        let (batch, steps) = measure(&store, || {
            store
                .pending_application_authority_batch(Some(&cursor), 4)
                .unwrap()
        });
        let returned_ids: Vec<_> = batch.into_iter().map(|entry| entry.message_id).collect();
        assert_eq!(
            returned_ids, tail_ids,
            "cursor pagination must strictly return rows after the cursor in message_id order"
        );
        assert!(
            steps < 500,
            "pending_application_authority_batch cursor seek must stay small (total_rows={total_rows}, steps={steps})"
        );
        if let Some(prev) = previous.replace(steps) {
            assert_eq!(
                steps, prev,
                "pending_application_authority_batch cursor work must not grow with earlier rows"
            );
        }
    }
}

/// Marking recovery re-checks due for a route (or a route+relay unit) must
/// seek `account_recovery_units` on its primary key instead of scanning every
/// route and relay in the account.
#[test]
fn recovery_recheck_due_query_work() {
    use crate::TransportReconciliationRoute;

    let _measurement = QUERY_MEASUREMENT.lock().unwrap();
    let target_route = TransportReconciliationRoute::Group([0xaa; 32]);
    let (target_kind, target_id) = target_route.storage_key();

    let mut prev_unit = None;
    let mut prev_route = None;
    for unrelated_routes in [16_i64, 256_i64] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        {
            let conn = store.lock().unwrap();
            conn.execute(
                "INSERT INTO account_recovery_units (route_kind, route_id, relay, recheck_completed_at_seconds)
                 VALUES (?1, ?2, 'wss://r0.example', 1000), (?1, ?2, 'wss://r1.example', 1000)",
                rusqlite::params![target_kind, target_id],
            )
            .unwrap();
            conn.execute(
                "WITH RECURSIVE
                     g(i) AS (VALUES(1) UNION ALL SELECT i + 1 FROM g WHERE i < ?1),
                     r(j) AS (VALUES(0) UNION ALL SELECT j + 1 FROM r WHERE j < 3)
                 INSERT INTO account_recovery_units (route_kind, route_id, relay, recheck_completed_at_seconds)
                 SELECT 1, CAST(printf('other-route-%020d', g.i) AS BLOB),
                     printf('wss://r%d.example', r.j), 1000
                 FROM g, r",
                rusqlite::params![unrelated_routes],
            )
            .unwrap();
        }

        let app = store.app_storage();
        let (_, unit_steps) = measure(&store, || {
            app.make_recovery_recheck_due(&target_route, Some("wss://r0.example"), Some(500))
                .unwrap();
        });
        let (_, route_steps) = measure(&store, || {
            app.make_recovery_recheck_due(&target_route, None, Some(400))
                .unwrap();
        });

        let read_recheck = |relay: &str| -> (Option<i64>, i64) {
            store
                .lock()
                .unwrap()
                .query_row(
                    "SELECT recheck_position_seconds, recheck_revision
                     FROM account_recovery_units
                     WHERE route_kind = ?1 AND route_id = ?2 AND relay = ?3",
                    rusqlite::params![target_kind, target_id, relay],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap()
        };
        assert_eq!(read_recheck("wss://r0.example"), (Some(400), 2));
        assert_eq!(read_recheck("wss://r1.example"), (Some(400), 1));
        let unrelated_touched: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM account_recovery_units
                 WHERE route_id != ?1 AND recheck_revision != 0",
                [target_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(unrelated_touched, 0);

        assert!(
            unit_steps < 500 && route_steps < 500,
            "recheck_due work must stay small (unrelated_routes={unrelated_routes}, unit_steps={unit_steps}, route_steps={route_steps})"
        );
        if let Some(prev) = prev_unit.replace(unit_steps) {
            assert_eq!(
                unit_steps, prev,
                "single-unit recheck_due work must not grow with unrelated routes"
            );
        }
        if let Some(prev) = prev_route.replace(route_steps) {
            assert_eq!(
                route_steps, prev,
                "route-scoped recheck_due work must not grow with unrelated routes"
            );
        }
    }
}

/// Un-covering a single route's recovery coverage must seek
/// `account_recovery_coverage` by `(route_kind, route_id)` on its primary key
/// instead of walking every route's coverage through the `until_seconds` index.
#[test]
fn recovery_coverage_uncover_query_work() {
    use crate::TransportReconciliationRoute;
    use crate::app::recovery_copies::CopyFloorReason;

    let _measurement = QUERY_MEASUREMENT.lock().unwrap();
    let target_route = TransportReconciliationRoute::Group([0xbb; 32]);
    let (target_kind, target_id) = target_route.storage_key();

    let mut previous = None;
    for unrelated_routes in [16_i64, 256_i64] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        {
            let conn = store.lock().unwrap();
            conn.execute(
                "INSERT INTO account_recovery_coverage
                     (route_kind, route_id, relay, proof, since_seconds, until_seconds, recorded_at_seconds)
                 VALUES (?1, ?2, 'wss://r0.example', 1, 100, 900, 1000)",
                rusqlite::params![target_kind, target_id],
            )
            .unwrap();
            conn.execute(
                "WITH RECURSIVE
                     g(i) AS (VALUES(1) UNION ALL SELECT i + 1 FROM g WHERE i < ?1),
                     s(j) AS (VALUES(0) UNION ALL SELECT j + 1 FROM s WHERE j < 3)
                 INSERT INTO account_recovery_coverage
                     (route_kind, route_id, relay, proof, since_seconds, until_seconds, recorded_at_seconds)
                 SELECT 1, CAST(printf('other-cov-%022d', g.i) AS BLOB),
                     'wss://r0.example', 1, 600 + s.j * 100, 650 + s.j * 100, 1000
                 FROM g, s",
                rusqlite::params![unrelated_routes],
            )
            .unwrap();
        }

        let app = store.app_storage();
        let (_, steps) = measure(&store, || {
            app.uncover_recovery_coverage(
                std::slice::from_ref(&target_route),
                500,
                CopyFloorReason::Clamp,
            )
            .unwrap();
        });

        let target_until: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT until_seconds FROM account_recovery_coverage
                 WHERE route_kind = ?1 AND route_id = ?2",
                rusqlite::params![target_kind, target_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(target_until, 499);
        let unrelated_remaining: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM account_recovery_coverage WHERE route_id != ?1",
                [target_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(unrelated_remaining, unrelated_routes * 4);

        assert!(
            steps < 1_000,
            "uncover_recovery_coverage work must stay small (unrelated_routes={unrelated_routes}, steps={steps})"
        );
        if let Some(prev) = previous.replace(steps) {
            assert_eq!(
                steps, prev,
                "uncover_recovery_coverage work must not grow with unrelated routes"
            );
        }
    }
}

/// Reading relay-scoped staged recovery usage must seek
/// `account_recovery_staged_relay(route_kind, route_id, relay)` rather than
/// scanning every other relay's staged events on the route.
#[test]
fn staged_recovery_usage_query_work() {
    use crate::TransportReconciliationRoute;

    let _measurement = QUERY_MEASUREMENT.lock().unwrap();
    let target_route = TransportReconciliationRoute::Group([0xcc; 32]);
    let (target_kind, target_id) = target_route.storage_key();

    let mut previous = None;
    for other_relay_rows in [32_i64, 512_i64] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        {
            let conn = store.lock().unwrap();
            conn.execute(
                "INSERT INTO account_recovery_staged
                     (event_id, route_kind, route_id, relay, created_at_seconds, payload, metadata, format, bytes, staged_at_seconds)
                 VALUES
                     (CAST('target-evt-01' AS BLOB), ?1, ?2, 'wss://target.example', 100, x'01', x'01', 1, 120, 1000),
                     (CAST('target-evt-02' AS BLOB), ?1, ?2, 'wss://target.example', 101, x'01', x'01', 1, 80, 1000)",
                rusqlite::params![target_kind, target_id],
            )
            .unwrap();
            conn.execute(
                "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x + 1 FROM n WHERE x < ?1)
                 INSERT INTO account_recovery_staged
                     (event_id, route_kind, route_id, relay, created_at_seconds, payload, metadata, format, bytes, staged_at_seconds)
                 SELECT CAST(printf('other-evt-%022d', x) AS BLOB),
                     ?2, ?3, 'wss://other.example', 100 + x, x'01', x'01', 1, 50, 1000
                 FROM n",
                rusqlite::params![other_relay_rows, target_kind, target_id],
            )
            .unwrap();
        }

        let app = store.app_storage();
        let (usage, steps) = measure(&store, || {
            app.staged_recovery_usage(
                std::slice::from_ref(&target_route),
                Some("wss://target.example"),
            )
            .unwrap()
        });
        assert_eq!(usage.events, 2);
        assert_eq!(usage.bytes, 200);
        let all_usage = app
            .staged_recovery_usage(std::slice::from_ref(&target_route), None)
            .unwrap();
        assert_eq!(all_usage.events, 2 + other_relay_rows as u64);
        assert_eq!(all_usage.bytes, 200 + (other_relay_rows as u64) * 50);

        assert!(
            steps < 500,
            "relay-scoped staged_recovery_usage work must stay small (other_relay_rows={other_relay_rows}, steps={steps})"
        );
        if let Some(prev) = previous.replace(steps) {
            assert_eq!(
                steps, prev,
                "relay-scoped staged_recovery_usage work must not grow with other relays' staged rows"
            );
        }
    }
}

/// Finite Keep media sweeps must seek the indexed effective keep-age on
/// `attachment_acquisition` so empty sweeps and bounded 64-row backlog drains
/// stay independent of both recent retained acquisitions and stale cleaned
/// `attachment_history` rows (mdk#5202).
#[test]
fn keep_media_empty_sweep_and_backlog_query_work() {
    const DAY: i64 = 86_400;
    const NOW: i64 = 400 * DAY;
    const CUTOFF: i64 = NOW - 30 * DAY;
    const BACKLOG: i64 = 150;

    let _measurement = QUERY_MEASUREMENT.lock().unwrap();
    let mut prev_empty_steps = None;
    let mut prev_backlog_batch_steps = None;

    for count in [256_i64, 4_096_i64] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        app.set_attachment_keep_media(crate::AttachmentKeepMedia::ThirtyDays)
            .unwrap();
        {
            let conn = store.lock().unwrap();
            seed_fixture_numbers(&conn, count);
            conn.execute_batch(
                "INSERT INTO account_groups(group_id_hex, endpoint, updated_at, pending_confirmation)
                 VALUES ('aa', 'fixture', 0, 0);",
            )
            .unwrap();
            // Recent retained acquisitions (all at or after CUTOFF), stale
            // cleaned history rows (old received_at, no acquisition), old
            // hidden completed acquisitions (blocked sender, visible=0), old
            // body-less completed acquisitions (corrupt/lost body), and old
            // unfinished explicit requests (ineligible for Keep media sweep).
            conn.execute(
                "INSERT INTO app_events(group_id_hex, message_id_hex, source_message_id_hex,
                     direction, sender, plaintext, kind, tags_json, recorded_at, received_at)
                 SELECT 'aa', printf('r%063x', x), printf('r%063x', x),
                     'received', 'sender', '', 9, '[]', ?1 + x, ?1 + x FROM fixture_numbers
                 UNION ALL
                 SELECT 'aa', printf('s%063x', x), printf('s%063x', x),
                     'received', 'sender', '', 9, '[]', x, x FROM fixture_numbers
                 UNION ALL
                 SELECT 'aa', printf('h%063x', x), printf('h%063x', x),
                     'received', 'blocked', '', 9, '[]', x, x FROM fixture_numbers
                 UNION ALL
                 SELECT 'aa', printf('l%063x', x), printf('l%063x', x),
                     'received', 'sender', '', 9, '[]', x, x FROM fixture_numbers
                 UNION ALL
                 SELECT 'aa', printf('e%063x', x), printf('e%063x', x),
                     'received', 'sender', '', 9, '[]', x, x FROM fixture_numbers WHERE x <= 64",
                [CUTOFF],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO attachment_history(group_id_hex, message_id_hex, attachment_index,
                     source_message_id_hex, source_epoch, sender, timeline_at, received_at,
                     order_class, order_primary, order_phase, order_at, slot_json, visible)
                 SELECT 'aa', printf('r%063x', x), 0, printf('r%063x', x), 1, 'sender',
                     ?1 + x, ?1 + x, 0, ?1 + x, 0, ?1 + x, '[]', 1 FROM fixture_numbers
                 UNION ALL
                 SELECT 'aa', printf('s%063x', x), 0, printf('s%063x', x), 1, 'sender',
                     x, x, 0, x, 0, x, '[]', 1 FROM fixture_numbers
                 UNION ALL
                 SELECT 'aa', printf('h%063x', x), 0, printf('h%063x', x), 1, 'blocked',
                     x, x, 0, x, 0, x, '[]', 0 FROM fixture_numbers
                 UNION ALL
                 SELECT 'aa', printf('l%063x', x), 0, printf('l%063x', x), 1, 'sender',
                     x, x, 0, x, 0, x, '[]', 1 FROM fixture_numbers
                 UNION ALL
                 SELECT 'aa', printf('e%063x', x), 0, printf('e%063x', x), 1, 'sender',
                     x, x, 0, x, 0, x, '[]', 1 FROM fixture_numbers WHERE x <= 64",
                [CUTOFF],
            )
            .unwrap();
            conn.execute_batch(
                "INSERT INTO attachment_acquisition(token, group_id_hex, message_id_hex,
                     attachment_index, source_message_id_hex, source_epoch, slot_json,
                     plaintext_digest, state, due)
                 SELECT CAST(printf('r%015x', x) AS BLOB), 'aa', printf('r%063x', x), 0,
                     printf('r%063x', x), 1, '[]', zeroblob(32), 3, NULL FROM fixture_numbers;
                 INSERT INTO retained_attachment_bytes(token, byte_len, bytes)
                 SELECT CAST(printf('r%015x', x) AS BLOB), 1, x'01' FROM fixture_numbers;
                 INSERT INTO attachment_acquisition(token, group_id_hex, message_id_hex,
                     attachment_index, source_message_id_hex, source_epoch, slot_json,
                     plaintext_digest, state, due)
                 SELECT CAST(printf('h%015x', x) AS BLOB), 'aa', printf('h%063x', x), 0,
                     printf('h%063x', x), 1, '[]', zeroblob(32), 3, NULL FROM fixture_numbers;
                 INSERT INTO retained_attachment_bytes(token, byte_len, bytes)
                 SELECT CAST(printf('h%015x', x) AS BLOB), 1, x'03' FROM fixture_numbers;
                 INSERT INTO attachment_acquisition(token, group_id_hex, message_id_hex,
                     attachment_index, source_message_id_hex, source_epoch, slot_json,
                     plaintext_digest, state, due)
                 SELECT CAST(printf('l%015x', x) AS BLOB), 'aa', printf('l%063x', x), 0,
                     printf('l%063x', x), 1, '[]', zeroblob(32), 3, NULL FROM fixture_numbers;
                 INSERT INTO attachment_acquisition(token, group_id_hex, message_id_hex,
                     attachment_index, source_message_id_hex, source_epoch, slot_json,
                     plaintext_digest, state, due, explicit_request, keep_from)
                 SELECT CAST(printf('e%015x', x) AS BLOB), 'aa', printf('e%063x', x), 0,
                     printf('e%063x', x), 1, '[]', zeroblob(32), 4, NULL, 1, x
                 FROM fixture_numbers WHERE x <= 64;
                 DROP TABLE fixture_numbers;",
            )
            .unwrap();
        }

        let (empty, empty_steps) = measure(&store, || {
            app.clean_attachments_past_keep_window(NOW as u64).unwrap()
        });
        assert_eq!(empty.removed, 0);
        assert!(!empty.more);
        assert!(
            empty_steps < 400,
            "empty Keep media sweep must stay bounded (count={count}, steps={empty_steps})"
        );
        if let Some(prev) = prev_empty_steps.replace(empty_steps) {
            assert_eq!(
                empty_steps, prev,
                "empty Keep media sweep VM work must not grow with recent acquisitions or stale history"
            );
        }

        // Seed a >64-row expired backlog on top of the recent retained rows and
        // stale history rows.
        {
            let conn = store.lock().unwrap();
            seed_fixture_numbers(&conn, BACKLOG);
            conn.execute_batch(
                "INSERT INTO app_events(group_id_hex, message_id_hex, source_message_id_hex,
                     direction, sender, plaintext, kind, tags_json, recorded_at, received_at)
                 SELECT 'aa', printf('b%063x', x), printf('b%063x', x),
                     'received', 'sender', '', 9, '[]', 1000 + x, 1000 + x FROM fixture_numbers;
                 INSERT INTO attachment_history(group_id_hex, message_id_hex, attachment_index,
                     source_message_id_hex, source_epoch, sender, timeline_at, received_at,
                     order_class, order_primary, order_phase, order_at, slot_json, visible)
                 SELECT 'aa', printf('b%063x', x), 0, printf('b%063x', x), 1, 'sender',
                     1000 + x, 1000 + x, 0, 1000 + x, 0, 1000 + x, '[]', 1 FROM fixture_numbers;
                 INSERT INTO attachment_acquisition(token, group_id_hex, message_id_hex,
                     attachment_index, source_message_id_hex, source_epoch, slot_json,
                     plaintext_digest, state, due)
                 SELECT CAST(printf('b%015x', x) AS BLOB), 'aa', printf('b%063x', x), 0,
                     printf('b%063x', x), 1, '[]', zeroblob(32), 3, NULL FROM fixture_numbers;
                 INSERT INTO retained_attachment_bytes(token, byte_len, bytes)
                 SELECT CAST(printf('b%015x', x) AS BLOB), 1, x'02' FROM fixture_numbers;
                 DROP TABLE fixture_numbers;",
            )
            .unwrap();
        }

        let (batch1, batch1_steps) = measure(&store, || {
            app.clean_attachments_past_keep_window(NOW as u64).unwrap()
        });
        assert_eq!(batch1.removed, crate::ATTACHMENT_REMOVAL_BATCH);
        assert!(batch1.more);
        if let Some(prev) = prev_backlog_batch_steps.replace(batch1_steps) {
            assert_eq!(
                batch1_steps, prev,
                "64-row backlog batch VM work must not grow with recent acquisitions or stale history"
            );
        }

        // Drain the rest of the backlog and confirm empty sweep returns to flat O(log N).
        let batch2 = app.clean_attachments_past_keep_window(NOW as u64).unwrap();
        assert_eq!(batch2.removed, crate::ATTACHMENT_REMOVAL_BATCH);
        assert!(batch2.more);
        let batch3 = app.clean_attachments_past_keep_window(NOW as u64).unwrap();
        assert_eq!(
            batch3.removed,
            (BACKLOG as usize) - 2 * crate::ATTACHMENT_REMOVAL_BATCH
        );
        assert!(!batch3.more);

        let (post_empty, post_empty_steps) = measure(&store, || {
            app.clean_attachments_past_keep_window(NOW as u64).unwrap()
        });
        assert_eq!(post_empty.removed, 0);
        assert!(!post_empty.more);
        assert_eq!(post_empty_steps, empty_steps);
    }
}

/// Staging recovery proofs and recording multi-slice coverage since a mark must
/// seek only account-wide and target-route rows in
/// `account_recovery_coverage_uncovers`, keeping VM work flat as unrelated
/// post-mark routes grow up to the 4,096-row uncover log cap (mdk#5211).
#[test]
fn record_coverage_since_and_stage_slice_query_work() {
    use crate::{
        RecoveryCoverageProof, RecoveryCoverageRange, RecoveryCoverageSlice, RecoveryStagedSlice,
        TransportReconciliationRoute,
    };

    let _measurement = QUERY_MEASUREMENT.lock().unwrap();
    let target_route = TransportReconciliationRoute::Group([0xdd; 32]);
    let inbox_route = TransportReconciliationRoute::Inbox;
    let (target_kind, target_id) = target_route.storage_key();
    let (inbox_kind, inbox_id) = inbox_route.storage_key();

    let mut prev_stage_steps = None;
    let mut prev_inbox_steps = None;
    let mut prev_uncovered_routes_steps = None;

    for unrelated_rows in [100_i64, 1_000_i64, 4_000_i64] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();

        // Advance generation to 1 with a pre-mark uncover on `target_route`,
        // then capture `mark` so generation 1 is excluded while 2.. are post-mark.
        {
            let conn = store.lock().unwrap();
            conn.execute(
                "INSERT INTO account_recovery_coverage_uncovers
                     (generation, route_kind, route_id, since_seconds, until_seconds, recorded_at_seconds)
                 VALUES (1, ?1, ?2, 100, 199, 1000)",
                rusqlite::params![target_kind, target_id],
            )
            .unwrap();
            conn.execute(
                "UPDATE account_recovery_coverage_uncover_state
                 SET generation = 1, pruned_through = 0 WHERE singleton = 1",
                [],
            )
            .unwrap();
        }
        let mark = app.recovery_coverage_mark().unwrap();

        {
            let conn = store.lock().unwrap();
            // Post-mark relevant rows:
            //   gen 2: target_route bounded [300, 399]
            //   gen 3: account-wide bounded [700, 749]
            //   gen 4: account-wide open [900, ∞)
            //   gen 5: inbox bounded [450, 499]
            conn.execute(
                "INSERT INTO account_recovery_coverage_uncovers
                     (generation, route_kind, route_id, since_seconds, until_seconds, recorded_at_seconds)
                 VALUES
                     (2, ?1, ?2, 300, 399, 1000),
                     (3, NULL, NULL, 700, 749, 1000),
                     (4, NULL, NULL, 900, NULL, 1000),
                     (5, ?3, ?4, 450, 499, 1000)",
                rusqlite::params![target_kind, target_id, inbox_kind, inbox_id],
            )
            .unwrap();
            // Unrelated post-mark group routes scaling from 100 to 4,000 rows.
            conn.execute(
                "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x + 1 FROM n WHERE x < ?1)
                 INSERT INTO account_recovery_coverage_uncovers
                     (generation, route_kind, route_id, since_seconds, until_seconds, recorded_at_seconds)
                 SELECT 5 + x, 1, CAST(printf('other-uncov-%020d', x) AS BLOB), 100, 999, 1000
                 FROM n",
                [unrelated_rows],
            )
            .unwrap();
            conn.execute(
                "UPDATE account_recovery_coverage_uncover_state
                 SET generation = ?1, pruned_through = 0 WHERE singleton = 1",
                [5 + unrelated_rows],
            )
            .unwrap();
        }

        let stage_covered = [
            RecoveryCoverageRange {
                since_seconds: 100,
                until_seconds: 199,
            },
            RecoveryCoverageRange {
                since_seconds: 250,
                until_seconds: 500,
            },
            RecoveryCoverageRange {
                since_seconds: 650,
                until_seconds: 950,
            },
        ];
        let (staged, stage_steps) = measure(&store, || {
            app.stage_recovery_slice(
                &RecoveryStagedSlice {
                    route: &target_route,
                    relay: "wss://relay.example",
                    events: &[],
                    fetched_bytes: 0,
                    covered: &stage_covered,
                    proof: RecoveryCoverageProof::SweepSlice,
                    mark,
                },
                2_000,
            )
            .unwrap()
        });
        assert!(staged.covered);
        assert_eq!(
            app.recovery_coverage_ranges(&target_route, "wss://relay.example")
                .unwrap()
                .into_iter()
                .map(|proved| (proved.range.since_seconds, proved.range.until_seconds))
                .collect::<Vec<_>>(),
            vec![(100, 199), (250, 299), (400, 500), (650, 699), (750, 899)],
            "target route must subtract post-mark target + account-wide uncovers only"
        );

        let inbox_slices = [
            RecoveryCoverageSlice {
                route: &inbox_route,
                relay: "wss://relay-a.example",
                since_seconds: 400,
                until_seconds: 950,
                proof: RecoveryCoverageProof::Comparison,
            },
            RecoveryCoverageSlice {
                route: &inbox_route,
                relay: "wss://relay-b.example",
                since_seconds: 400,
                until_seconds: 950,
                proof: RecoveryCoverageProof::Comparison,
            },
        ];
        let (inbox_ok, inbox_steps) = measure(&store, || {
            app.record_recovery_coverage_since(&inbox_slices, 2_000, mark)
                .unwrap()
        });
        assert!(inbox_ok);
        for relay in ["wss://relay-a.example", "wss://relay-b.example"] {
            assert_eq!(
                app.recovery_coverage_ranges(&inbox_route, relay)
                    .unwrap()
                    .into_iter()
                    .map(|proved| (proved.range.since_seconds, proved.range.until_seconds))
                    .collect::<Vec<_>>(),
                vec![(400, 449), (500, 699), (750, 899)],
                "inbox route on {relay} must subtract post-mark inbox + account-wide uncovers only"
            );
        }

        // Verify `recovery_coverage_uncovered_routes_since` at a recent mark
        // continues seeking `account_recovery_coverage_uncovers_generation`
        // rather than scanning the new route index.
        let recent_mark = app.recovery_coverage_mark().unwrap();
        let (recent_routes, uncovered_routes_steps) = measure(&store, || {
            app.recovery_coverage_uncovered_routes_since(recent_mark)
                .unwrap()
        });
        assert_eq!(recent_routes, Some(Vec::new()));

        assert!(
            stage_steps < 1_500 && inbox_steps < 1_500 && uncovered_routes_steps < 300,
            "VM work must stay bounded (unrelated_rows={unrelated_rows}, stage_steps={stage_steps}, inbox_steps={inbox_steps}, uncovered_routes_steps={uncovered_routes_steps})"
        );
        if let Some(prev) = prev_stage_steps.replace(stage_steps) {
            assert_eq!(
                stage_steps, prev,
                "stage_recovery_slice VM work must not grow with unrelated post-mark uncovers"
            );
        }
        if let Some(prev) = prev_inbox_steps.replace(inbox_steps) {
            assert_eq!(
                inbox_steps, prev,
                "record_recovery_coverage_since VM work must not grow with unrelated post-mark uncovers"
            );
        }
        if let Some(prev) = prev_uncovered_routes_steps.replace(uncovered_routes_steps) {
            assert_eq!(
                uncovered_routes_steps, prev,
                "recovery_coverage_uncovered_routes_since VM work must stay flat at the tip"
            );
        }
    }
}
