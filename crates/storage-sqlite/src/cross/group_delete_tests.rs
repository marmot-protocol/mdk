//! What deleting a chat and forgetting a group leave behind: every table that holds
//! a group's rows has to do what [`GROUP_DELETES`] says.

use crate::SqliteAccountStorage;
use crate::base::boundary_tests::fresh_schema;
use crate::base::codec::serialize;
use crate::base::table_owners::{GROUP_DELETES, GroupDelete};
use crate::protocol::openmls_storage::mls_group_key;
use cgka_traits::engine::GroupEvent;
use cgka_traits::storage::{IssuedPrivateKeyPackage, PrivateKeyPackageKind};
use cgka_traits::transport::Timestamp;
use cgka_traits::types::GroupId;
use rusqlite::config::DbConfig;
use rusqlite::types::Value;
use rusqlite::{Connection, params_from_iter};
use std::collections::BTreeMap;

/// The group that goes, and one that has to keep its rows. All values in their
/// rows are made of these numbers, which no state in the schema uses.
const DELETED: u8 = 100;
const OTHER: u8 = 200;

/// The tables whose row says that a group has ended.
const ENDED: [&str; 2] = ["cgka_disband_tombstones", "cgka_group_reinit_lineage"];

struct GroupTable {
    name: String,
    delete: GroupDelete,
    columns: Vec<Column>,
}

struct Column {
    name: String,
    declared: String,
    in_primary_key: bool,
}

impl Column {
    fn names_a_group(&self) -> bool {
        ["group_id", "group_key", "chat_id", "route_id"]
            .iter()
            .any(|part| self.name.contains(part))
    }
}

/// Every table that holds a group's rows: the listed ones, the ones that refer to
/// those, and the ones with a column that names a group or its route.
fn group_tables(conn: &Connection) -> Vec<GroupTable> {
    let schema = fresh_schema();
    let mut deletes: BTreeMap<&str, GroupDelete> = GROUP_DELETES.iter().copied().collect();
    assert_eq!(
        deletes.len(),
        GROUP_DELETES.len(),
        "GROUP_DELETES names a table twice"
    );
    let mut known = 0;
    while known < deletes.len() {
        known = deletes.len();
        for (child, parent) in &schema.foreign_keys {
            if let Some(&delete) = deletes.get(parent.as_str()) {
                deletes.entry(child).or_insert(delete);
            }
        }
    }

    let mut found = Vec::new();
    let mut unstated = Vec::new();
    for name in &schema.tables {
        let columns = columns(conn, name);
        if let Some(delete) = deletes.remove(name.as_str()) {
            found.push(GroupTable {
                name: name.clone(),
                delete,
                columns,
            });
        } else if columns.iter().any(Column::names_a_group) {
            unstated.push(name);
        }
    }
    let gone: Vec<_> = deletes.keys().collect();
    assert!(
        unstated.is_empty() && gone.is_empty(),
        "GROUP_DELETES in src/base/table_owners.rs must say when a table loses a group's rows.\n\
         Add these, and make src/cross/wipe.rs delete their rows then: {unstated:?}\n\
         Remove these, which a fresh database no longer has: {gone:?}"
    );
    found
}

/// The columns of `table` that take a value; a generated one is hidden.
fn columns(conn: &Connection, table: &str) -> Vec<Column> {
    conn.prepare("SELECT name, type, pk > 0 FROM pragma_table_xinfo(?1) WHERE hidden = 0")
        .unwrap()
        .query_map([table], |row| {
            Ok(Column {
                name: row.get(0)?,
                declared: row.get(1)?,
                in_primary_key: row.get(2)?,
            })
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

/// What `column` of `table` holds in the row of the group `n`. Columns of one type
/// hold one value, so foreign keys find the rows of their own group. Only a route
/// has an id of its own, and the second group that a row names is another one.
fn value(table: &str, column: &Column, n: u8) -> Value {
    let group_id = GroupId::new(vec![n; 16]);
    let id = |n: u8| match column.declared.as_str() {
        "BLOB" => Value::Blob(vec![n; 16]),
        _ => Value::Text(hex::encode([n; 16])),
    };
    match (table, column.name.as_str()) {
        ("openmls_values", "group_key") => Value::Blob(mls_group_key(&group_id).unwrap()),
        // A delete reads the events that wait for the app, and the offers.
        ("pending_application_events", "record") => {
            Value::Blob(serialize(&GroupEvent::LocalGroupCopyRestored { group_id }).unwrap())
        }
        ("cgka_private_key_packages", "record") => Value::Blob(
            serialize(&IssuedPrivateKeyPackage {
                key_package_ref: vec![n; 16],
                recipient_slot: [0; 32],
                not_before: 0,
                not_after: 0,
                key_package: Vec::new(),
                issued_at: 0,
                hand_off_queued: false,
                counted: false,
                request_id: None,
                kind: PrivateKeyPackageKind::ReInitOffer {
                    old_group_id: group_id,
                    old_leaf_index: 0,
                    old_leaf_signature_key: Vec::new(),
                    target_ciphersuite: 0,
                    answered_request_ids: Vec::new(),
                },
            })
            .unwrap(),
        ),
        // OpenMLS's current version, a group's route, a complete file and the only
        // row of the account.
        ("openmls_values", "provider_version")
        | (_, "route_kind")
        | ("media_files", "state")
        | (_, "singleton") => Value::Integer(1),
        (_, "route_id" | "transport_group_id") => Value::Blob(vec![n; 32]),
        ("sibling_welcome_resends", "device_group_id") => id(n + 1),
        (_, name) if name.starts_with("successor_group_id") => id(n + 1),
        _ if column.declared == "INTEGER" => Value::Integer(n.into()),
        _ => id(n),
    }
}

/// Gives both groups a row in each of `tables`. Nothing checks the rows while they
/// are written. Their foreign keys are checked afterwards, because a delete finds
/// many of them only through those.
fn fill(conn: &Connection, tables: &[&GroupTable]) {
    let set_checks = |on: bool| {
        conn.pragma_update(None, "foreign_keys", on).unwrap();
        conn.pragma_update(None, "ignore_check_constraints", !on)
            .unwrap();
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, on)
            .unwrap();
    };
    set_checks(false);
    for table in tables {
        let names: Vec<_> = table.columns.iter().map(|c| c.name.as_str()).collect();
        let insert = format!(
            "INSERT INTO {}(\"{}\") VALUES({})",
            table.name,
            names.join("\",\""),
            vec!["?"; names.len()].join(",")
        );
        for n in rows_of(table) {
            let row = table.columns.iter().map(|c| value(&table.name, c, n));
            conn.execute(&insert, params_from_iter(row))
                .unwrap_or_else(|error| panic!("no row for {}: {error}", table.name));
        }
    }
    // The triggers that count the bytes of attachments did not see these rows.
    conn.execute(
        "UPDATE attachment_retention_usage SET byte_count = 1000000",
        [],
    )
    .unwrap();
    set_checks(true);
    let mut check = conn.prepare("PRAGMA foreign_key_check").unwrap();
    let dangling: Vec<(String, String)> = check
        .query_map([], |row| Ok((row.get(0)?, row.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    for (child, parent) in dangling {
        assert!(
            tables.iter().all(|table| table.name != parent),
            "`value` must make the row of {child} refer to its group's row in {parent}"
        );
    }
}

/// The groups with a row in `table`. One with a single row for the account has
/// room for one group.
fn rows_of(table: &GroupTable) -> Vec<u8> {
    if table.columns.iter().any(|c| c.name == "singleton") {
        vec![DELETED]
    } else {
        vec![DELETED, OTHER]
    }
}

/// Whether `table` has the row of the group `n`, by the columns that name the group
/// or else by the row's key.
fn holds(conn: &Connection, table: &GroupTable, n: u8) -> bool {
    let named = table.columns.iter().any(Column::names_a_group);
    let key: Vec<_> = table
        .columns
        .iter()
        .filter(|c| {
            if named {
                c.names_a_group()
            } else {
                c.in_primary_key
            }
        })
        .collect();
    let matches: Vec<_> = key.iter().map(|c| format!("\"{}\" = ?", c.name)).collect();
    let sql = format!(
        "SELECT EXISTS(SELECT 1 FROM {} WHERE {})",
        table.name,
        matches.join(" AND ")
    );
    let values = key.iter().map(|c| value(&table.name, c, n));
    conn.query_row(&sql, params_from_iter(values), |row| row.get(0))
        .unwrap()
}

#[test]
fn a_delete_leaves_what_every_table_says_and_touches_no_other_group() {
    let schema = SqliteAccountStorage::in_memory_for_test().unwrap();
    let all = group_tables(&schema.lock().unwrap());
    for (case, ended, forget) in [
        ("deleting a chat", false, false),
        ("deleting the chat of an ended group", true, false),
        ("forgetting a group", false, true),
        ("forgetting an ended group", true, true),
    ] {
        let tables: Vec<_> = all
            .iter()
            .filter(|table| ended || !ENDED.contains(&table.name.as_str()))
            .collect();
        let store = SqliteAccountStorage::in_memory_for_test().unwrap();
        fill(&store.lock().unwrap(), &tables);

        let group = hex::encode([DELETED; 16]);
        if forget {
            store.forget_group_local_data(&group, Timestamp(1)).unwrap();
        } else {
            store.delete_local_group_data(&group).unwrap();
        }

        let conn = store.lock().unwrap();
        let mut wrong = Vec::new();
        for table in tables {
            let goes = match table.delete {
                GroupDelete::WithChat => true,
                GroupDelete::WithGroup => ended || forget,
                GroupDelete::OnForget => forget,
                GroupDelete::Never(_) => false,
            };
            for n in rows_of(table) {
                // A forget empties this journal for every group.
                let goes = goes && (n == DELETED || table.name == "attachment_body_removals");
                if holds(&conn, table, n) == goes {
                    wrong.push(format!(
                        "{} {} the rows of {}, but says {:?}",
                        table.name,
                        if goes { "keeps" } else { "loses" },
                        if n == DELETED {
                            "the group"
                        } else {
                            "another group"
                        },
                        table.delete
                    ));
                }
            }
        }
        assert!(wrong.is_empty(), "{case}:\n{}", wrong.join("\n"));
    }
}
