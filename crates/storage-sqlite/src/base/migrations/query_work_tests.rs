use crate::SqliteAccountStorage;
use crate::app::encrypted_media_secrets::retire_unreferenced_encrypted_media_secret_epochs_tx;
use crate::base::query_work_test_support::{QUERY_MEASUREMENT, measure, measured};
use std::collections::BTreeSet;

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
    use cgka_traits::message::MessageState;
    use cgka_traits::storage::{MessageStorage, OpenMlsContentFilter};
    use cgka_traits::types::{EpochId, GroupId};

    const GRAPH_STATES: [MessageState; 5] = [
        MessageState::Sent,
        MessageState::Created,
        MessageState::Retryable,
        MessageState::ConvergenceDeferred,
        MessageState::Processed,
    ];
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
    use cgka_traits::message::MessageState;
    use cgka_traits::storage::{MessageStorage, OpenMlsContentFilter};
    use cgka_traits::types::{EpochId, GroupId};

    const GRAPH_STATES: [MessageState; 5] = [
        MessageState::Sent,
        MessageState::Created,
        MessageState::Retryable,
        MessageState::ConvergenceDeferred,
        MessageState::Processed,
    ];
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
    conn.execute_batch("CREATE TEMP TABLE fixture_numbers(x INTEGER PRIMARY KEY);")
        .unwrap();
    conn.execute(
        "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x < ?1)
         INSERT INTO fixture_numbers SELECT x FROM n",
        [count],
    )
    .unwrap();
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
    use cgka_traits::storage::{KeyPackageBundleStorage, MessageStorage};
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
            store.stored_key_package_bundles().unwrap()
        });
        assert_eq!(packages.len(), 4);
        assert!(
            packages
                .iter()
                .all(|package| package.value.as_slice() == [0])
        );

        // Each deleted row also runs its group-write, KeyPackage-write, and
        // OpenMLS write-epoch triggers (mdk#3273).
        measured(&store, "proposal queue cleanup", 260, || {
            store.openmls.clear_proposal_queue::<openmls::group::GroupId,
                openmls::ciphersuite::hash_ref::ProposalRef>(&openmls::group::GroupId::from_slice(&[0xaa])).unwrap();
        });
        let remaining: i64 = store
            .lock()
            .unwrap()
            .query_row("SELECT count(*) FROM openmls_values", [], |row| row.get(0))
            .unwrap();
        assert_eq!(remaining, count + 4);

        measured(&store, "local deletion frontier", 400, || {
            store.delete_local_group_data("cc").unwrap();
        });
        let frontier = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT message_insert_order FROM local_group_deletion_frontiers
             WHERE group_id_hex = 'cc'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap();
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
        let retained: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM transport_reconciliation_items",
                [],
                |row| row.get(0),
            )
            .unwrap();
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
    assert_eq!(store.stored_key_package_bundles().unwrap().len(), 4);
    store.openmls.clear_proposal_queue::<openmls::group::GroupId,
        openmls::ciphersuite::hash_ref::ProposalRef>(
            &openmls::group::GroupId::from_slice(&[0xaa])).unwrap();
    let remaining: i64 = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT count(*) FROM openmls_values WHERE label = CAST('QueuedProposal' AS BLOB)",
            [],
            |row| row.get(0),
        )
        .unwrap();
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
        let mut query = conn
            .prepare(&format!("PRAGMA table_info({table})"))
            .unwrap();
        let columns = query
            .query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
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
        let mut rows = Vec::new();
        for (table, column_names) in &tables {
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT {column_names} FROM {table} ORDER BY rowid"
                ))
                .unwrap();
            let columns = stmt.column_count();
            rows.extend(
                stmt.query_map([], |row| {
                    (0..columns)
                        .map(|column| row.get::<_, rusqlite::types::Value>(column))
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
    super::migration_0063_query_indexes::apply(&tx).unwrap();
    tx.execute_batch("DROP INDEX idx_openmls_values_group;")
        .unwrap();
    super::migration_0063_query_indexes::apply(&tx).unwrap();
    tx.commit().unwrap();
    assert_eq!(contents(&conn), before);
    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");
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
            let retained: i64 = conn.query_row(
                    "SELECT count(*) FROM encrypted_media_epoch_secrets WHERE retention_managed = 1",
                    [], |row| row.get(0),
                ).unwrap();
            assert_eq!(retained, 2);
            let references: i64 = conn
                .query_row(
                    "SELECT count(*) FROM encrypted_media_epoch_secret_references",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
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
    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");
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
        let updated: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT updated_at FROM chat_list_rows WHERE group_id_hex = 'aa'",
                [],
                |row| row.get(0),
            )
            .unwrap();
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
            conn.execute_batch("CREATE TEMP TABLE fixture_numbers(x INTEGER PRIMARY KEY);")
                .unwrap();
            conn.execute(
                "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x < ?1)
                 INSERT INTO fixture_numbers SELECT x FROM n",
                [count],
            )
            .unwrap();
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
        assert!(
            probe_steps < 100,
            "arm_due_recovery_probes used {probe_steps}"
        );
        assert!(
            pending_steps < 100,
            "pending_recovery_probes used {pending_steps}"
        );
        assert!(
            parked_steps < 100,
            "parked_recovery_routes used {parked_steps}"
        );
        assert!(
            released_steps < 100,
            "newest_released used {released_steps}"
        );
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

/// Seed one group with `members` senders, each with `history` chat messages,
/// a newer deleted message and a newer reaction, and one silent account per
/// eight. Returns the roster, silent accounts included.
fn seed_member_activity(store: &SqliteAccountStorage, members: i64, history: i64) -> Vec<String> {
    let conn = store.lock().unwrap();
    conn.execute_batch("CREATE TEMP TABLE fixture_numbers(x INTEGER PRIMARY KEY);")
        .unwrap();
    conn.execute(
        "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x < ?1)
         INSERT INTO fixture_numbers SELECT x FROM n",
        [members.max(history + 2)],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO app_events(group_id_hex, message_id_hex, source_message_id_hex, direction,
             sender, plaintext, kind, tags_json, recorded_at, received_at)
         SELECT 'aa', printf('%032x%032x', m.x, h.x), printf('%064x', m.x * 100000 + h.x),
                'received', printf('%064x', m.x), 'text',
                CASE WHEN h.x = ?2 + 2 THEN 7 ELSE 9 END, '[]',
                h.x * 10 + m.x % 7, h.x * 10 + m.x % 7
         FROM fixture_numbers AS m, fixture_numbers AS h
         WHERE m.x <= ?1 AND m.x % 8 != 0 AND h.x <= ?2 + 2",
        [members, history],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO message_timeline(group_id_hex, message_id_hex, source_message_id_hex,
             direction, sender, plaintext, kind, tags_json, timeline_at, received_at,
             reactions_json, deleted)
         SELECT group_id_hex, message_id_hex, source_message_id_hex, direction, sender,
                plaintext, kind, tags_json, recorded_at, received_at,
                '{\"by_emoji\":{},\"user_reactions\":[]}',
                recorded_at / 10 = ?1 + 1
         FROM app_events WHERE kind = 9",
        [history],
    )
    .unwrap();
    conn.execute_batch("DROP TABLE fixture_numbers;").unwrap();
    (1..=members)
        .map(|member| format!("{member:064x}"))
        .collect()
}

/// The member-activity read (mdk#4089) answers a 500+ member roster with one
/// index seek per member: its VM work does not grow with each member's
/// history, grows about linearly with the roster, and its plan reads
/// `app_events` only through the partial index.
#[test]
fn group_member_activity_query_work() {
    use crate::app::timeline::member_activity::member_activity_sql;
    use crate::{GroupMemberActivityOrder, GroupMemberActivityQuery};

    let _measurement = QUERY_MEASUREMENT.lock().unwrap();
    let mut work = std::collections::BTreeMap::new();
    for (members, history) in [(512i64, 8i64), (512, 64), (1_024, 8)] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let roster = seed_member_activity(&store, members, history);
        let app = store.app_storage();
        let full = GroupMemberActivityQuery {
            order: GroupMemberActivityOrder::OldestFirst,
            limit: Some(1_000),
            ..Default::default()
        };
        let started = std::time::Instant::now();
        let (page, steps) = measure(&store, || {
            app.group_member_activity_at("aa", &roster, &full, 1)
                .unwrap()
        });
        let elapsed = started.elapsed();
        let silent = usize::try_from(members / 8).unwrap();
        assert_eq!(page.members.len(), roster.len().min(1_000));
        assert!(
            page.members[..silent]
                .iter()
                .all(|row| row.last_message_at.is_none())
        );
        // The newest message is deleted, so the one before it counts.
        let first_sender = page.members[silent].last_message_at.unwrap();
        assert_eq!(first_sender / 10, u64::try_from(history).unwrap());
        let latest_page = GroupMemberActivityQuery {
            limit: Some(100),
            inactive_since: Some(u64::try_from(history).unwrap() * 10 + 3),
            ..Default::default()
        };
        let started = std::time::Instant::now();
        let (page, page_steps) = measure(&store, || {
            app.group_member_activity_at("aa", &roster, &latest_page, 1)
                .unwrap()
        });
        let page_elapsed = started.elapsed();
        assert_eq!(page.members.len(), 100);
        assert!(page.next_cursor.is_some());
        eprintln!(
            "member activity: {members} members x {history} messages: full read {steps} steps \
             in {elapsed:?}; inactive page of 100 {page_steps} steps in {page_elapsed:?}"
        );
        work.insert((members, history), steps);

        let conn = store.lock().unwrap();
        for (order, cutoff, cursor) in [
            (GroupMemberActivityOrder::LatestFirst, false, false),
            (GroupMemberActivityOrder::OldestFirst, true, true),
        ] {
            let mut statement = conn
                .prepare(&format!(
                    "EXPLAIN QUERY PLAN {}",
                    member_activity_sql(order, cutoff, cursor)
                ))
                .unwrap();
            let nulls = vec![rusqlite::types::Null; statement.parameter_count()];
            let plan = statement
                .query_map(rusqlite::params_from_iter(nulls), |row| {
                    row.get::<_, String>(3)
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            if members == 512 && history == 8 {
                eprintln!(
                    "member activity plan ({order:?}, {cutoff}, {cursor}):\n{}",
                    plan.join("\n")
                );
            }
            assert!(
                plan.iter().any(|line| line
                    .contains("SEARCH source USING INDEX app_events_group_sender_messages")),
                "{plan:#?}"
            );
            assert!(
                !plan.iter().any(|line| line.starts_with("SCAN source")
                    || line.starts_with("SCAN event")
                    || line.contains("SCAN message_timeline")
                    || line.starts_with("SCAN app_events")),
                "{plan:#?}"
            );
        }
    }
    let (small, deep, wide) = (work[&(512, 8)], work[&(512, 64)], work[&(1_024, 8)]);
    assert!(
        deep <= small + small / 20,
        "eightfold history grew the read from {small} to {deep} steps"
    );
    assert!(
        wide <= small * 2 + small / 5,
        "doubling the roster grew the read from {small} to {wide} steps"
    );
}

/// Give `sender` `count` chat messages in group `aa`, newer than any
/// `seed_member_activity` row, projected as `projection`: `visible`,
/// `deleted` or `invalidated`.
fn add_member_messages(store: &SqliteAccountStorage, sender: &str, count: i64, projection: &str) {
    if count <= 0 {
        return;
    }
    let conn = store.lock().unwrap();
    conn.execute(
        "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x < ?2)
         INSERT INTO app_events(group_id_hex, message_id_hex, source_message_id_hex, direction,
             sender, plaintext, kind, tags_json, recorded_at, received_at)
         SELECT 'aa', printf('ee%062x', x), printf('ef%062x', x), 'received', ?1, 'text', 9,
                '[]', 1000000 + x, 1000000 + x
         FROM n",
        rusqlite::params![sender, count],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO message_timeline(group_id_hex, message_id_hex, source_message_id_hex,
             direction, sender, plaintext, kind, tags_json, timeline_at, received_at,
             reactions_json, deleted, invalidation_status)
         SELECT group_id_hex, message_id_hex, source_message_id_hex, direction, sender,
                plaintext, kind, tags_json, recorded_at, received_at,
                '{\"by_emoji\":{},\"user_reactions\":[]}',
                ?1 = 'deleted', CASE WHEN ?1 = 'invalidated' THEN 'LosingBranch' END
         FROM app_events WHERE message_id_hex LIKE 'ee%'",
        [projection],
    )
    .unwrap();
}

/// The member-activity read's worst cases (mdk#4089). A blocked account
/// costs no walk of its history, nor does any member of a group whose
/// invitation is blocked. A member whose newest messages are all rejected
/// (deleted or invalidated) costs one index step per rejected row before
/// its counted message: linear in that suffix, which this measures.
#[test]
fn group_member_activity_blocked_and_rejected_history_work() {
    use crate::{GroupMemberActivityOrder, GroupMemberActivityQuery};

    let _measurement = QUERY_MEASUREMENT.lock().unwrap();
    let query = GroupMemberActivityQuery {
        order: GroupMemberActivityOrder::OldestFirst,
        limit: Some(1_000),
        ..Default::default()
    };
    let first = format!("{:064x}", 1);
    let read = |store: &SqliteAccountStorage, roster: &[String]| {
        let app = store.app_storage();
        let started = std::time::Instant::now();
        let (page, steps) = measure(store, || {
            app.group_member_activity_at("aa", roster, &query, 1)
                .unwrap()
        });
        (page, steps, started.elapsed())
    };
    let first_row = |page: &crate::GroupMemberActivityPage| {
        page.members
            .iter()
            .find(|row| row.member_id_hex == first)
            .unwrap()
            .last_message_at
    };

    // One blocked member with no extra history, then with 20,000 messages.
    let mut blocked = Vec::new();
    for history in [0i64, 20_000] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let roster = seed_member_activity(&store, 512, 8);
        add_member_messages(&store, &first, history, "visible");
        store
            .lock()
            .unwrap()
            .execute("INSERT INTO user_blocks VALUES (?1, 0, 0)", [&first])
            .unwrap();
        let (page, steps, elapsed) = read(&store, &roster);
        assert_eq!(first_row(&page), None);
        eprintln!(
            "member activity: 512 members, one blocked with {history} more messages: \
             {steps} steps in {elapsed:?}"
        );
        blocked.push(steps);

        store
            .lock()
            .unwrap()
            .execute("INSERT INTO blocked_pending_invites VALUES ('aa')", [])
            .unwrap();
        let (page, group_steps, elapsed) = read(&store, &roster);
        assert!(page.members.iter().all(|row| row.last_message_at.is_none()));
        eprintln!(
            "member activity: 512 members, group invitation blocked: \
             {group_steps} steps in {elapsed:?}"
        );
        assert!(
            group_steps < steps,
            "a blocked group read {group_steps} steps, its open read {steps}"
        );
    }
    assert_eq!(
        blocked[0], blocked[1],
        "a blocked member's history must not be walked"
    );

    // One member whose newest messages are all rejected.
    let mut rejected = Vec::new();
    for (projection, suffix) in [
        ("deleted", 0i64),
        ("deleted", 1_000),
        ("deleted", 10_000),
        ("invalidated", 10_000),
    ] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let roster = seed_member_activity(&store, 512, 8);
        add_member_messages(&store, &first, suffix, projection);
        let (page, steps, elapsed) = read(&store, &roster);
        // The seeded newest message is deleted, so the one before it counts.
        assert_eq!(first_row(&page).map(|at| at / 10), Some(8));
        eprintln!(
            "member activity: 512 members, one with {suffix} newer {projection} messages: \
             {steps} steps in {elapsed:?}"
        );
        rejected.push((suffix, steps));
    }
    let base = rejected[0].1;
    for (suffix, steps) in &rejected[1..] {
        let per_row = (steps - base) / suffix;
        assert!(
            (1..=40).contains(&per_row),
            "{suffix} rejected rows cost {per_row} steps each"
        );
    }
}
