//! Actual device-roster apply must distinguish backend faults from invalid input.

use super::*;
use cgka_engine::{ConvergenceClock, openmls_projection::OpenMlsProjectionError};
use cgka_traits::convergence_pass::{ConvergencePassPhase, ConvergencePassStep};
use cgka_traits::{ConvergencePassStorage, EpochId, MessageState};
use rusqlite::{Connection, types::Value};
use std::collections::BTreeMap;
use storage_sqlite::{SqlCipherHardening, SqlCipherKey, open_hardened_sqlcipher};

fn observer(path: &std::path::Path, key: &SqlCipherKey) -> Connection {
    let sql = Connection::open(path).unwrap();
    open_hardened_sqlcipher(&sql, key, SqlCipherHardening::live_cache()).unwrap();
    sql
}

fn protocol_rows(sql: &Connection) -> BTreeMap<String, Vec<Vec<Value>>> {
    let tables = sql.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND (name LIKE 'cgka_%' OR name LIKE 'openmls_%') AND name NOT IN ('cgka_convergence_passes', 'cgka_openmls_write_epoch') ORDER BY name")
        .unwrap().query_map([], |row| row.get::<_, String>(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
    tables
        .into_iter()
        .map(|name| {
            let columns = sql
                .prepare(&format!("SELECT * FROM {name}"))
                .unwrap()
                .column_count();
            let order = (1..=columns)
                .map(|column| column.to_string())
                .collect::<Vec<_>>()
                .join(",");
            let rows = sql
                .prepare(&format!("SELECT * FROM {name} ORDER BY {order}"))
                .unwrap()
                .query_map([], |row| {
                    (0..columns).map(|column| row.get(column)).collect()
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            (name, rows)
        })
        .collect()
}

#[test]
fn roster_departure_backend_read_failure_retains_public_apply_for_retry() {
    let dir = tempfile::tempdir().unwrap();
    let phone_path = dir.path().join("phone.sqlite");
    let laptop_path = dir.path().join("laptop.sqlite");
    let phone_key = SqlCipherKey::raw([0x75; 32]);
    let laptop_key = SqlCipherKey::raw([0x76; 32]);
    let phone_storage = SqliteAccountStorage::open_encrypted(&phone_path, &phone_key).unwrap();
    let laptop_storage = SqliteAccountStorage::open_encrypted(&laptop_path, &laptop_key).unwrap();
    let clock = ManualConvergenceClock::new(1_000, 10_000);
    let account = b"roster-replay-read";
    let mut phone = build_roster_device(
        phone_storage.clone(),
        account,
        Some(&clock),
        Box::new(PEELER),
        None,
    );
    let mut laptop = build_roster_device(
        laptop_storage.clone(),
        account,
        Some(&clock),
        Box::new(PEELER),
        None,
    );
    let gid = found_device_group(
        &mut phone,
        // Slot 2 is an entry with no key and no device, which departs
        // without a leaf.
        &roster(&[(1, "Phone"), (2, "Watch"), (3, "Laptop")]),
        &mut [&mut laptop],
    );
    // Founding helper explicitly settles at 1_000_000. Keep the actual clock
    // beyond that boundary before opening the next real collecting pass.
    clock.advance_ms(2_000_000);
    let source_epoch = laptop.engine.epoch(&gid).unwrap();
    let mut expected = roster_of(&phone, &gid);
    expected.devices.remove(&slot(2));
    let commit = send_commit(
        &mut phone,
        roster_update(&gid, vec![DeviceRosterOperationV1::RemoveDevice(slot(2))]),
        &gid,
    );
    let source_sql = observer(&phone_path, &phone_key);
    let group_key =
        serde_json::to_vec(&openmls::group::GroupId::from_slice(gid.as_slice())).unwrap();
    let target: Vec<u8> = source_sql
        .query_row(
            "SELECT value FROM openmls_values WHERE label=?1 AND group_key=?2",
            rusqlite::params![b"GroupContext".as_slice(), group_key],
            |row| row.get(0),
        )
        .unwrap();
    drop(source_sql);
    assert!(matches!(
        laptop.engine.ingest(commit.clone()).unwrap(),
        IngestOutcome::Buffered { .. }
    ));
    assert_eq!(laptop.engine.epoch(&gid).unwrap(), source_epoch);
    let content_id = sha256_id(&commit.payload);
    let retained = laptop_storage.get_message(&content_id).unwrap();
    let collecting = laptop_storage.convergence_pass(&gid).unwrap().unwrap();
    assert_eq!(collecting.phase, ConvergencePassPhase::Collecting);
    let sql = observer(&laptop_path, &laptop_key);
    let before = protocol_rows(&sql);
    laptop.engine.drain_events();
    sql.execute_batch(&format!("CREATE TRIGGER fail_roster_departure_read AFTER INSERT ON openmls_values WHEN NEW.label=X'{}' AND NEW.value=X'{}' BEGIN UPDATE cgka_groups SET record=X'ff' WHERE id=X'{}'; END;",hex::encode(b"GroupContext"),hex::encode(target),hex::encode(gid.as_slice()))).unwrap();
    clock.advance_ms(10_000);
    let failed = laptop
        .engine
        .converge_stored_openmls_messages_at(&gid, clock.now().monotonic_ms);
    // The trigger poisons `cgka_groups` only after our exact target merge
    // writes `GroupContext`. Roster departures are persisted through
    // `update_group_record_from_replay` (no separate departure read); probe-only
    // native loads and profile reads preceded it, and probes skip that writer.
    assert!(
        matches!(&failed, Err(OpenMlsProjectionError::Storage(reason)) if reason.starts_with("load post-replay record:")),
        "post-merge record read fault must remain infrastructure, got {failed:?}"
    );
    assert!(
        protocol_rows(&sql) == before,
        "failed apply must restore every native/protocol row except its explicit pass progress"
    );
    assert_eq!(laptop_storage.get_message(&content_id).unwrap(), retained);
    assert_eq!(laptop.engine.epoch(&gid).unwrap(), source_epoch);
    assert!(laptop.engine.drain_events().is_empty());
    let pass = laptop_storage.convergence_pass(&gid).unwrap().unwrap();
    assert_eq!(pass.generation, collecting.generation);
    assert_eq!(pass.base_epoch, collecting.base_epoch);
    assert_eq!(pass.members, collecting.members);
    assert_eq!(pass.phase, ConvergencePassPhase::Resolving);
    assert_eq!(
        pass.retry.as_ref().unwrap().failed_step,
        ConvergencePassStep::Apply
    );
    assert_eq!(pass.retry.as_ref().unwrap().failed_attempts, 1);
    sql.execute_batch("DROP TRIGGER fail_roster_departure_read")
        .unwrap();
    drop(sql);
    drop(laptop);
    laptop_storage.close().unwrap();
    drop(laptop_storage);
    let storage = SqliteAccountStorage::open_encrypted(&laptop_path, &laptop_key).unwrap();
    let mut laptop = build_roster_device(
        storage.clone(),
        account,
        Some(&clock),
        Box::new(PEELER),
        None,
    );
    laptop.engine.hydrate_all_stored_groups().unwrap();
    assert!(laptop.engine.quarantined_groups().is_empty());
    clock.advance_ms(10_000);
    let healed = laptop
        .engine
        .converge_stored_openmls_messages_at(&gid, clock.now().monotonic_ms)
        .unwrap();
    assert_eq!(
        healed.accepted_commits,
        vec![hex::encode(content_id.as_slice())]
    );
    assert_eq!(roster_of(&laptop, &gid), expected);
    let group = storage.get_group(&gid).unwrap();
    assert!(
        group
            .device_roster_departures
            .iter()
            .any(|cause| cause.slot == slot(2) && cause.commit_id == content_id)
    );
    assert_eq!(
        laptop.engine.epoch(&gid).unwrap(),
        EpochId(source_epoch.0 + 1)
    );
    assert_eq!(
        storage.get_message(&content_id).unwrap().state,
        MessageState::Processed
    );
    drop(laptop);
    storage.close().unwrap();
    drop(phone);
    phone_storage.close().unwrap();
}

#[cfg(feature = "test-policy-overrides")]
#[test]
fn own_commit_checkpoint_replay_preserves_device_roster_departures() {
    use cgka_traits::app_components::DeviceStatusV1;
    use cgka_traits::group::DeviceRosterDepartureCause;
    let dir = tempfile::tempdir().unwrap();
    let phone_path = dir.path().join("phone-own-checkpoint.sqlite");
    let laptop_path = dir.path().join("laptop-own-checkpoint.sqlite");
    let tablet_path = dir.path().join("tablet-own-checkpoint.sqlite");
    let phone_key = SqlCipherKey::raw([0x77; 32]);
    let laptop_key = SqlCipherKey::raw([0x78; 32]);
    let tablet_key = SqlCipherKey::raw([0x79; 32]);
    let phone_storage = SqliteAccountStorage::open_encrypted(&phone_path, &phone_key).unwrap();
    let laptop_storage = SqliteAccountStorage::open_encrypted(&laptop_path, &laptop_key).unwrap();
    let tablet_storage = SqliteAccountStorage::open_encrypted(&tablet_path, &tablet_key).unwrap();
    let clock = ManualConvergenceClock::new(1_000, 10_000);
    let account = b"roster-own-checkpoint";
    let mut phone = build_roster_device(
        phone_storage.clone(),
        account,
        Some(&clock),
        Box::new(PEELER),
        None,
    );
    let mut laptop = build_roster_device(
        laptop_storage.clone(),
        account,
        Some(&clock),
        Box::new(PEELER),
        None,
    );
    let mut tablet = build_roster_device(
        tablet_storage.clone(),
        account,
        Some(&clock),
        Box::new(PEELER),
        None,
    );
    let gid = found_device_group(
        &mut phone,
        &roster(&[(1, "Phone"), (2, "Watch"), (3, "Laptop"), (4, "Tablet")]),
        &mut [&mut laptop, &mut tablet],
    );
    clock.advance_ms(2_000_000);

    // Laptop builds a 3-commit rival branch at the fork epoch so phone first
    // reorgs onto laptop's branch (clearing phone's live departure record).
    let mut laptop_rivals = Vec::new();
    for idx in 1..=3 {
        let mut entry = roster_of(&laptop, &gid)
            .devices
            .get(&slot(3))
            .unwrap()
            .clone();
        entry.label = format!("Laptop Rival {idx}");
        laptop_rivals.push(send_commit(
            &mut laptop,
            roster_update(
                &gid,
                vec![DeviceRosterOperationV1::SetDevice(slot(3), entry)],
            ),
            &gid,
        ));
    }
    // Phone marks Watch Moved and removes it in two own commits, producing
    // checkpoints for both commits and recording a Moved departure.
    let mut watch_moved = roster_of(&phone, &gid)
        .devices
        .get(&slot(2))
        .unwrap()
        .clone();
    watch_moved.status = DeviceStatusV1::Moved;
    phone.engine.write_moved_status_for_tests();
    let moved = send_commit(
        &mut phone,
        roster_update(
            &gid,
            vec![DeviceRosterOperationV1::SetDevice(slot(2), watch_moved)],
        ),
        &gid,
    );
    let cleanup = send_commit(
        &mut phone,
        roster_update(&gid, vec![DeviceRosterOperationV1::RemoveDevice(slot(2))]),
        &gid,
    );
    let cleanup_id = sha256_id(&cleanup.payload);

    // Before replay, phone's confirmed own commit recorded the Moved departure.
    let before_cause = phone
        .engine
        .group_record(&gid)
        .unwrap()
        .device_roster_departures
        .into_iter()
        .find(|d| d.slot == slot(2))
        .expect("own cleanup commit must record Moved departure");
    assert_eq!(before_cause.cause, DeviceRosterDepartureCause::Moved);
    assert_eq!(before_cause.commit_id, cleanup_id);

    // Phone adopts laptop's longer 3-commit branch, clearing its live departure.
    for rival in &laptop_rivals {
        phone.engine.ingest(rival.clone()).unwrap();
    }
    clock.advance_ms(10_000);
    phone
        .engine
        .converge_stored_openmls_messages_at(&gid, clock.now().monotonic_ms)
        .unwrap();
    assert!(
        phone
            .engine
            .group_record(&gid)
            .unwrap()
            .device_roster_departures
            .is_empty(),
        "reorg onto laptop's branch clears phone's departure"
    );

    // Tablet adopts phone's two commits and extends them by two more commits
    // (total length 4 > 3), forcing phone to rewind back to the fork anchor
    // and replay through its own checkpoints.
    for commit in [&moved, &cleanup] {
        tablet.engine.ingest(commit.clone()).unwrap();
    }
    clock.advance_ms(10_000);
    tablet
        .engine
        .converge_stored_openmls_messages_at(&gid, clock.now().monotonic_ms)
        .unwrap();
    let mut tablet_extensions = Vec::new();
    for idx in 1..=2 {
        let mut entry = roster_of(&tablet, &gid)
            .devices
            .get(&slot(4))
            .unwrap()
            .clone();
        entry.label = format!("Tablet Ext {idx}");
        tablet_extensions.push(send_commit(
            &mut tablet,
            roster_update(
                &gid,
                vec![DeviceRosterOperationV1::SetDevice(slot(4), entry)],
            ),
            &gid,
        ));
    }
    let final_epoch = tablet.engine.epoch(&gid).unwrap();

    for ext in &tablet_extensions {
        phone.engine.ingest(ext.clone()).unwrap();
    }
    clock.advance_ms(10_000);
    let applied = phone
        .engine
        .converge_stored_openmls_messages_at(&gid, clock.now().monotonic_ms)
        .unwrap();
    assert_eq!(
        applied.accepted_commits,
        vec![
            hex::encode(sha256_id(&moved.payload).as_slice()),
            hex::encode(cleanup_id.as_slice()),
            hex::encode(sha256_id(&tablet_extensions[0].payload).as_slice()),
            hex::encode(sha256_id(&tablet_extensions[1].payload).as_slice()),
        ],
        "phone must rewind to the fork anchor and replay its own commits through checkpoints"
    );
    assert_eq!(phone.engine.epoch(&gid).unwrap(), final_epoch);

    let after_cause = phone
        .engine
        .group_record(&gid)
        .unwrap()
        .device_roster_departures
        .into_iter()
        .find(|d| d.slot == slot(2))
        .expect("own-commit checkpoint replay must preserve Moved departure");
    assert_eq!(after_cause, before_cause);

    // The retained anchor at the resulting epoch must preserve the departure too.
    phone_storage
        .rollback_group_to_snapshot(&gid, &format!("openmls-retained-anchor-{}", final_epoch.0))
        .unwrap();
    let anchored_cause = phone_storage
        .get_group(&gid)
        .unwrap()
        .device_roster_departures
        .into_iter()
        .find(|d| d.slot == slot(2))
        .expect("retained anchor after own-commit checkpoint replay must preserve Moved departure");
    assert_eq!(anchored_cause, before_cause);

    drop(phone);
    phone_storage.close().unwrap();
    drop(laptop);
    laptop_storage.close().unwrap();
    drop(tablet);
    tablet_storage.close().unwrap();
}
